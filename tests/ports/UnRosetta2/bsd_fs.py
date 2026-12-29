#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the read-only VFS and isolated writable mappings through synthetic ARM64 images."""

from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import dynamic  # noqa: E402
import file_mmap as vm  # noqa: E402
import guest  # noqa: E402

SYS_FORK = 2
SYS_READ = 3
SYS_WRITE = 4
SYS_OPEN = 5
SYS_CLOSE = 6
SYS_WAIT4 = 7
SYS_GETPID = 20
SYS_KILL = 37
SYS_DUP = 41
SYS_PIPE = 42
SYS_READLINK = 58
SYS_EXECVE = 59
SYS_DUP2 = 90
SYS_FCNTL = 92
SYS_MSYNC = 65
SYS_LSEEK = 199
SYS_FTRUNCATE = 201
SYS_POSIX_SPAWN = 244
SYS_SHM_OPEN, SYS_SHM_UNLINK = 266, 267
SYS_SEM_OPEN, SYS_SEM_CLOSE, SYS_SEM_UNLINK = 268, 269, 270
SYS_SEM_WAIT, SYS_SEM_TRYWAIT, SYS_SEM_POST = 271, 272, 273
SYS_STAT64 = 338
SYS_FSTAT64 = 339
SYS_KQUEUE, SYS_KEVENT = 362, 363
SYS_PID_RESUME = 434
SYS_GUARDED_OPEN, SYS_GUARDED_CLOSE, SYS_GUARDED_KQUEUE = 441, 442, 443
SYS_FACCESSAT = 466
SYS_PERSONA = 494
SYS_GETENTROPY = 500
SYS_PROC_INFO_EXTENDED_ID = 545

SUSPENDED_APP = "/bin/watch-setexec-suspended"
CONTINUED_APP = "/bin/watch-setexec-sigcont"


def sub_imm(a: guest.Arm64, rd: int, rn: int, imm: int) -> None:
    if not 0 <= imm <= 0xFFF:
        raise ValueError(imm)
    a.emit(0xD1000000 | (imm << 10) | ((rn & 31) << 5) | (rd & 31))


def call(a: guest.Arm64, number: int) -> None:
    a.mov_const(16, number)
    a.svc()


def build_app() -> bytes:
    content = b"vfs-ok!\n"
    a = guest.Arm64()
    sub_imm(a, 31, 31, 1024)  # PIDPATHINFO buffer; reused for data and stat64

    # proc_pidpath_audittoken: the buffer and size are in x6 and x7.
    for reg, value in enumerate((2, 0, 11, 1, 1, 0)):
        a.movz(reg, value)
    a.add_imm(6, 31, 0)
    a.movz(7, 1024)
    call(a, SYS_PROC_INFO_EXTENDED_ID)
    a.b_cond(guest.COND_CS, "fail")
    a.cmp_imm(0, 0)
    a.b_cond(guest.COND_NE, "fail")
    a.ldr64(9, 31, 0)
    a.mov_const(10, int.from_bytes(b"/bin/app", "little"))
    a.cmp_reg(9, 10)
    a.b_cond(guest.COND_NE, "fail")
    a.ldr64(9, 31, 8)
    a.cmp_imm(9, 0)
    a.b_cond(guest.COND_NE, "fail")

    # libdispatch probes the launch persona with PIDINFO(getpid(), V2).
    # A process not launched into a persona gets ESRCH, not a made-up ID.
    call(a, SYS_GETPID)
    vm.success(a, "fail", None)
    a.emit(0xB90003E0)  # str w0,[sp]
    vm.store(a, 31, 2, 8)
    a.movz(0, 6)
    a.movz(1, 0)
    a.add_imm(2, 31, 8)
    a.add_imm(3, 31, 0)
    call(a, SYS_PERSONA)
    vm.error(a, 3, "fail")
    vm.check_word(a, 31, 8, 2, "fail")

    # An exclusive open lock on a read-only file excludes another reader's
    # shared lock, but is independent of the OFD record locks tested below.
    a.adr(0, "path")
    a.movz(1, 0x24)  # O_RDONLY | O_EXLOCK | O_NONBLOCK
    a.movz(2, 0)
    call(a, SYS_OPEN)
    a.b_cond(guest.COND_CS, "fail")
    a.mov_reg(19, 0)
    a.adr(0, "path")
    a.movz(1, 0x14)  # O_RDONLY | O_SHLOCK | O_NONBLOCK
    call(a, SYS_OPEN)
    a.b_cond(guest.COND_CC, "fail")
    a.cmp_imm(0, 35)  # EWOULDBLOCK
    a.b_cond(guest.COND_NE, "fail")

    # F_GETPROTECTIONCLASS returns class D directly in x0, not via x2.
    a.mov_reg(0, 19)
    a.movz(1, 63)
    a.movz(2, 0)
    call(a, SYS_FCNTL)
    a.b_cond(guest.COND_CS, "fail")
    a.cmp_imm(0, 4)
    a.b_cond(guest.COND_NE, "fail")

    # read(fd, sp, 8)
    a.mov_reg(0, 19)
    a.add_imm(1, 31, 0)
    a.movz(2, len(content))
    call(a, SYS_READ)
    a.b_cond(guest.COND_CS, "fail")
    a.cmp_imm(0, len(content))
    a.b_cond(guest.COND_NE, "fail")
    a.ldr64(9, 31, 0)
    a.mov_const(10, int.from_bytes(content, "little"))
    a.cmp_reg(9, 10)
    a.b_cond(guest.COND_NE, "fail")

    # fstat64(fd, sp + 16): size is at offset 96 in Darwin stat64.
    a.mov_reg(0, 19)
    a.add_imm(1, 31, 16)
    call(a, SYS_FSTAT64)
    a.b_cond(guest.COND_CS, "fail")
    a.cmp_imm(0, 0)
    a.b_cond(guest.COND_NE, "fail")
    a.ldr64(9, 31, 16 + 96)
    a.movz(10, len(content))
    a.cmp_reg(9, 10)
    a.b_cond(guest.COND_NE, "fail")

    # A POSIX writer query must see the OFD read lock, then no conflict
    # after unlock. Darwin flock is {start, len, pid, type, whence}.
    for cmd, kind, expected in ((90, 1, None), (7, 3, 1), (90, 2, None), (7, 3, 2)):
        for offset, value in ((0, 2), (8, 4), (16, kind << 32)):
            a.mov_const(9, value)
            a.emit(0xF90003E9 | ((offset // 8) << 10))  # str x9,[sp,#offset]
        a.mov_reg(0, 19)
        a.movz(1, cmd)
        a.add_imm(2, 31, 0)
        call(a, SYS_FCNTL)
        a.b_cond(guest.COND_CS, "fail")
        if expected is not None:
            a.ldr64(9, 31, 16)
            a.mov_const(10, (expected << 32) | (0xFFFFFFFF if expected == 1 else 0))
            a.cmp_reg(9, 10)
            a.b_cond(guest.COND_NE, "fail")

    # lseek(fd, 0, SEEK_SET) and close(fd).
    a.mov_reg(0, 19)
    a.movz(1, 0)
    a.movz(2, 0)
    call(a, SYS_LSEEK)
    a.b_cond(guest.COND_CS, "fail")
    a.cmp_imm(0, 0)
    a.b_cond(guest.COND_NE, "fail")
    a.mov_reg(0, 19)
    call(a, SYS_CLOSE)
    a.b_cond(guest.COND_CS, "fail")
    a.cmp_imm(0, 0)
    a.b_cond(guest.COND_NE, "fail")

    # Opening a root file for write must fail with EROFS.
    a.adr(0, "path")
    a.movz(1, 1)
    a.movz(2, 0)
    call(a, SYS_OPEN)
    a.b_cond(guest.COND_CC, "fail")
    a.cmp_imm(0, 30)
    a.b_cond(guest.COND_NE, "fail")

    # stat64("/test.txt", sp + 16) and readlink("/link", sp, 16).
    a.adr(0, "path")
    a.add_imm(1, 31, 16)
    call(a, SYS_STAT64)
    a.b_cond(guest.COND_CS, "fail")
    a.cmp_imm(0, 0)
    a.b_cond(guest.COND_NE, "fail")
    a.ldr64(9, 31, 16 + 96)
    a.movz(10, len(content))
    a.cmp_reg(9, 10)
    a.b_cond(guest.COND_NE, "fail")

    a.adr(0, "link")
    a.add_imm(1, 31, 0)
    a.movz(2, 16)
    call(a, SYS_READLINK)
    a.b_cond(guest.COND_CS, "fail")
    a.cmp_imm(0, len(b"/test.txt"))
    a.b_cond(guest.COND_NE, "fail")
    a.ldr64(9, 31, 0)
    a.mov_const(10, int.from_bytes(b"/test.tx", "little"))
    a.cmp_reg(9, 10)
    a.b_cond(guest.COND_NE, "fail")

    # The search-only dirfd and faccessat flag combination used by lsd.
    a.adr(0, "root")
    a.mov_const(1, 0x40100000)  # O_SEARCH | O_DIRECTORY
    call(a, SYS_OPEN)
    a.b_cond(guest.COND_CS, "fail")
    a.mov_reg(19, 0)
    a.adr(1, "dangling")
    a.movz(2, 0)
    a.movz(3, 0x30)  # AT_EACCESS | AT_SYMLINK_NOFOLLOW
    call(a, SYS_FACCESSAT)
    a.b_cond(guest.COND_CS, "fail")
    a.mov_reg(0, 19)
    a.add_imm(1, 31, 0)
    a.movz(2, 1)
    call(a, SYS_READ)
    a.b_cond(guest.COND_CC, "fail")
    a.cmp_imm(0, 9)  # EBADF
    a.b_cond(guest.COND_NE, "fail")
    a.mov_reg(0, 19)
    call(a, SYS_CLOSE)
    a.b_cond(guest.COND_CS, "fail")

    # getentropy(sp, 8) succeeds.
    a.add_imm(0, 31, 0)
    a.movz(1, 8)
    call(a, SYS_GETENTROPY)
    a.b_cond(guest.COND_CS, "fail")
    a.cmp_imm(0, 0)
    a.b_cond(guest.COND_NE, "fail")

    guest.emit_exit(a, 0)
    a.label("fail")
    guest.emit_exit(a, 41)
    a.label("path")
    a.raw(b"/test.txt\x00")
    a.label("link")
    a.raw(b"/link\x00")
    a.label("root")
    a.raw(b"/\x00")
    a.label("dangling")
    a.raw(b"dangling\x00")
    return a.assemble()


def mapping_app() -> bytes:
    a = guest.Arm64()
    # securityd: 0777 is a POSIX object mode, not executable host code.
    for flags, target, prot in ((0x202, 20, vm.READ | vm.WRITE), (0, 21, vm.READ)):
        a.adr(0, "name")
        a.movz(1, flags)
        a.movz(2, 0o777)
        call(a, SYS_SHM_OPEN)
        vm.success(a, "shm", None)
        a.mov_reg(19, 0)
        if flags:
            a.movz(1, 4)
            call(a, SYS_FTRUNCATE)
            vm.success(a, "shm")
        vm.mmap(a, size=4, flags=vm.SHARED, prot=prot)
        vm.success(a, "shm", None)
        a.mov_reg(target, 0)
        a.mov_reg(0, 19)
        call(a, SYS_CLOSE)
        vm.success(a, "shm")

    # The same name must identify a separate semaphore even without a boot directory.
    a.adr(0, "name")
    a.movz(1, 0x200)
    a.movz(2, 0o400)
    a.movz(3, 1)
    call(a, SYS_SEM_OPEN)
    vm.success(a, "sem", None)
    a.mov_reg(19, 0)
    for number in (SYS_SEM_WAIT, SYS_SEM_TRYWAIT, SYS_SEM_POST, SYS_SEM_CLOSE):
        a.mov_reg(0, 19)
        call(a, number)
        if number == SYS_SEM_TRYWAIT:
            vm.error(a, 35, "sem")  # EAGAIN
        else:
            vm.success(a, "sem")
    for number in (SYS_SEM_UNLINK, SYS_SHM_UNLINK):
        a.adr(0, "name")
        call(a, number)
        vm.success(a, "unlink")
    a.movz(9, 0x1234)
    a.emit(0xB9000289)  # str w9,[x20]
    a.emit(0xB94002A9)  # ldr w9,[x21]
    vm.equals(a, 9, 0x1234, "alias")
    vm.vm_range(a, vm.SYS_MPROTECT, 21, vm.PAGE, vm.READ | vm.WRITE)
    vm.error(a, vm.EACCES, "alias")

    # logd: an O_RDWR temporary file is readable, but MAP_PRIVATE must
    # snapshot the bytes without moving the fd offset or writing them back.
    a.adr(0, "scratch")
    a.movz(1, 0x202)
    a.movz(2, 0o600)
    call(a, SYS_OPEN)
    vm.success(a, "snapshot", None)
    a.mov_reg(19, 0)
    a.adr(1, "initial")
    a.movz(2, 8)
    call(a, vm.SYS_WRITE)
    vm.success(a, "snapshot", 8)
    for flags, target in ((vm.PRIVATE, 22), (vm.SHARED, 23)):
        vm.mmap(a, size=8, flags=flags | vm.UNIX03)
        vm.success(a, "snapshot", None)
        a.mov_reg(target, 0)
        vm.check_word(a, target, 0, int.from_bytes(vm.FIRST, "little"), "snapshot")
    a.mov_reg(0, 19)
    a.movz(1, 0)
    a.movz(2, 1)  # SEEK_CUR
    call(a, SYS_LSEEK)
    vm.success(a, "snapshot", 8)
    vm.open_path(a, "scratch", 1)  # O_WRONLY
    vm.success(a, "writer", None)
    a.mov_reg(19, 0)
    a.adr(1, "updated")
    a.movz(2, 8)
    call(a, vm.SYS_WRITE)
    vm.success(a, "writer", 8)
    for flags in (vm.PRIVATE, vm.SHARED):
        vm.mmap(a, size=8, flags=flags)
        vm.error(a, vm.EACCES, "writer")
    vm.check_word(a, 22, 0, int.from_bytes(vm.FIRST, "little"), "isolation")
    vm.vm_range(a, vm.SYS_MPROTECT, 22, vm.PAGE, vm.READ | vm.WRITE)
    vm.success(a, "isolation")
    vm.store(a, 22, 0xABC)
    vm.vm_range(a, SYS_MSYNC, 22, 8, 0x10)
    vm.success(a, "isolation")
    vm.check_word(a, 23, 0, int.from_bytes(vm.SECOND, "little"), "isolation")
    vm.open_path(a, "scratch", 2)  # O_RDWR
    vm.success(a, "isolation", None)
    a.mov_reg(19, 0)
    vm.mmap(a, size=8, flags=vm.SHARED, prot=vm.READ | vm.WRITE)
    vm.success(a, "isolation", None)
    a.mov_reg(24, 0)
    vm.store(a, 24, 0xDEF)
    vm.vm_range(a, SYS_MSYNC, 24, 8, 0x10)
    vm.success(a, "isolation")
    vm.check_word(a, 23, 0, 0xDEF, "isolation")
    vm.check_word(a, 22, 0, 0xABC, "isolation")

    # Neither invalid handles nor executable files become shared buffers.
    vm.mmap(a, flags=vm.SHARED, invalid_fd=511)
    vm.error(a, vm.EBADF, "invalid")
    vm.open_path(a)
    vm.success(a, "invalid", None)
    a.mov_reg(19, 0)
    vm.mmap(a, flags=vm.SHARED)
    vm.error(a, vm.EINVAL, "invalid")
    guest.emit_exit(a, 0)
    for status, label in enumerate(("shm", "sem", "unlink", "alias", "snapshot", "writer",
                                    "isolation", "invalid"), 51):
        a.label(label)
        guest.emit_exit(a, status)
    a.label("name")
    a.raw(b"com.apple.lsd.firstboot\x00")
    a.label("scratch")
    a.raw(b"/scratch\x00")
    a.label("path")
    a.raw(b"/test.txt\x00")
    a.label("initial")
    a.raw(vm.FIRST)
    a.label("updated")
    a.raw(vm.SECOND)
    return a.assemble()


def fd_flags(a: guest.Arm64, fd: int, expected: int | None, fail: str) -> None:
    a.movz(0, fd)
    a.movz(1, 1)  # F_GETFD
    call(a, SYS_FCNTL)
    if expected is None:
        vm.error(a, vm.EBADF, fail)
    else:
        vm.success(a, fail, expected)


def guarded_app() -> bytes:
    a = guest.Arm64()
    sub_imm(a, 31, 31, 128)
    vm.store(a, 31, 0x1234567812345678)
    vm.store(a, 31, 0x1234567912345678, 8)
    vm.store(a, 31, 0, 16)  # wait status
    a.adr(0, "path")
    a.add_imm(1, 31, 0)
    a.movz(2, 0x1F)
    a.mov_const(3, 0x01000100)  # CLOEXEC | NOFOLLOW, implicit CLOFORK
    call(a, SYS_GUARDED_OPEN)
    vm.success(a, "open", 3)
    fd_flags(a, 3, 3, "open")
    a.adr(0, "path")
    a.mov_const(1, 0x09000100)
    call(a, SYS_OPEN)
    vm.success(a, "open", 4)
    a.movz(0, 4)
    call(a, SYS_DUP)
    vm.success(a, "open", 5)
    fd_flags(a, 5, 0, "open")

    a.add_imm(0, 31, 0)
    a.movz(1, 1)  # missing GUARD_DUP
    call(a, SYS_GUARDED_KQUEUE)
    vm.error(a, vm.EINVAL, "queue")
    a.add_imm(0, 31, 0)
    a.movz(1, 3)
    call(a, SYS_GUARDED_KQUEUE)
    vm.success(a, "queue", 6)
    fd_flags(a, 6, 3, "queue")
    # Queue a USER event before attempting invalid closes and replacement.
    for i, value in enumerate((0x771, (0x01000000 << 32) | 0x11FFF6, 0, 0x3937)):
        vm.store(a, 31, value, 32 + 8 * i)
    a.movz(0, 6)
    a.add_imm(1, 31, 32)
    a.movz(2, 1)
    for reg in (3, 4, 5):
        a.movz(reg, 0)
    call(a, SYS_KEVENT)
    vm.success(a, "queue")
    a.movz(0, 6)
    call(a, SYS_CLOSE)
    vm.error(a, 1, "guard")
    a.movz(0, 6)
    a.add_imm(1, 31, 8)
    call(a, SYS_GUARDED_CLOSE)
    vm.error(a, 1, "guard")
    a.movz(0, 5)
    a.movz(1, 6)
    call(a, SYS_DUP2)
    vm.error(a, 1, "guard")
    # Kqueue aliases are confined to the process even without FD_CLOFORK.
    call(a, SYS_KQUEUE)
    vm.success(a, "queue", 7)
    a.movz(0, 7)
    a.movz(1, 67)  # F_DUPFD_CLOEXEC
    a.movz(2, 8)
    call(a, SYS_FCNTL)
    vm.success(a, "queue", 8)
    fd_flags(a, 8, 1, "queue")

    call(a, SYS_FORK)
    vm.success(a, "fork", None)
    a.mov_reg(19, 0)
    a.cmp_imm(1, 0)
    a.b_cond(guest.COND_EQ, "parent")
    vm.equals(a, 1, 1, "child")
    call(a, SYS_GETPID)
    vm.success(a, "child", None)
    a.cmp_reg(0, 19)
    a.b_cond(guest.COND_NE, "child")
    for fd in (3, 4, 6, 7, 8):
        fd_flags(a, fd, None, "child")
    fd_flags(a, 5, 0, "child")
    a.movz(0, 5)
    a.add_imm(1, 31, 24)
    a.movz(2, 1)
    call(a, SYS_READ)
    vm.success(a, "child", 1)
    guest.emit_exit(a, 37)

    a.label("parent")
    a.mov_reg(0, 19)
    a.add_imm(1, 31, 16)
    a.movz(2, 0)
    a.movz(3, 0)
    call(a, SYS_WAIT4)
    vm.success(a, "wait", None)
    a.cmp_reg(0, 19)
    a.b_cond(guest.COND_NE, "wait")
    vm.check_word(a, 31, 16, 37 << 8, "wait")
    for fd in (3, 4, 6, 7):
        fd_flags(a, fd, 3, "parent_fd")
    a.movz(0, 4)
    a.movz(1, 0)
    a.movz(2, 1)  # SEEK_CUR: the child read through the shared alias
    call(a, SYS_LSEEK)
    vm.success(a, "parent_fd", 1)
    vm.store(a, 31, 0, 96)
    vm.store(a, 31, 0, 104)
    a.movz(0, 6)
    a.movz(1, 0)
    a.movz(2, 0)
    a.add_imm(3, 31, 64)
    a.movz(4, 1)
    a.add_imm(5, 31, 96)
    call(a, SYS_KEVENT)
    vm.success(a, "event", 1)
    vm.check_word(a, 31, 64, 0x771, "event")
    vm.check_word(a, 31, 88, 0x3937, "event")
    a.movz(0, 6)
    a.add_imm(1, 31, 0)
    call(a, SYS_GUARDED_CLOSE)
    vm.success(a, "guard")
    # A failed exec must leave the protected descriptor in the old image.
    a.adr(0, "next")
    a.movz(1, 0)
    a.movz(2, 0)
    call(a, SYS_EXECVE)
    vm.error(a, vm.EFAULT, "parent_fd")
    fd_flags(a, 3, 3, "parent_fd")
    a.movz(0, 3)
    call(a, SYS_CLOSE)
    vm.error(a, 1, "guard")
    a.adr(0, "next")
    a.emit(0xF90003E0)  # str x0,[sp]: argv = {path, NULL}
    vm.store(a, 31, 0, 8)
    a.add_imm(1, 31, 0)
    a.movz(2, 0)
    call(a, SYS_EXECVE)
    guest.emit_exit(a, 70)  # success does not return
    for status, label in enumerate(("open", "queue", "guard", "fork", "child", "wait",
                                    "parent_fd", "event"), 61):
        a.label(label)
        guest.emit_exit(a, status)
    a.label("path")
    a.raw(b"/test.txt\0")
    a.label("next")
    a.raw(b"/bin/inherited\0")
    return a.assemble()


def inherited_app() -> bytes:
    a = guest.Arm64()
    for fd in (3, 4, 6, 7, 8):
        fd_flags(a, fd, None, "fail")
    fd_flags(a, 5, 0, "fail")
    sub_imm(a, 31, 31, 16)
    a.movz(0, 5)
    a.add_imm(1, 31, 0)
    a.movz(2, 1)
    call(a, SYS_READ)
    vm.success(a, "fail", 1)
    a.ldrb(9, 31)
    vm.equals(a, 9, ord("f"), "fail")
    guest.emit_exit(a, 0)
    a.label("fail")
    guest.emit_exit(a, 71)
    return a.assemble()


def exec_watch(setexec: bool, *, resume: int | None = None) -> bytes:
    """Register before replacement, then test the pipe or START_SUSPENDED gate."""
    suspended = resume is not None
    if suspended and not setexec:
        raise ValueError("START_SUSPENDED requires posix_spawn")
    a = guest.Arm64()
    sub_imm(a, 31, 31, 512)
    call(a, SYS_PIPE)
    vm.success(a, "pipe", 3)
    vm.equals(a, 1, 4, "pipe")
    call(a, SYS_FORK)
    vm.success(a, "fork", None)
    a.cmp_imm(1, 0)
    a.b_cond(guest.COND_EQ, "parent")
    a.movz(0, 4)
    call(a, SYS_CLOSE)
    vm.success(a, "pipe")
    a.movz(0, 3)
    a.add_imm(1, 31, 0)
    a.movz(2, 1)
    call(a, SYS_READ)
    vm.success(a, "pipe", 1)
    a.adr(0, "target")
    a.emit(0xF90003E0)  # argv[0]
    vm.store(a, 31, 0, 8)
    if setexec:
        # 144-byte descriptor and macOS 27's 256-byte attributes.
        for off in range(16, 416, 8):
            vm.store(a, 31, 0, off)
        vm.store(a, 31, 256, 16)
        a.add_imm(9, 31, 160)
        a.emit(0xF9000FE9)  # str x9,[sp,#24]
        vm.store(a, 31, 0xC0 if suspended else 0x40, 160)  # SETEXEC [+ START_SUSPENDED]
        a.mov_reg(1, 0)
        a.movz(0, 0)
        a.add_imm(2, 31, 16)
        a.add_imm(3, 31, 0)
        a.movz(4, 0)
        call(a, SYS_POSIX_SPAWN)
    else:
        a.add_imm(1, 31, 0)
        a.movz(2, 0)
        call(a, SYS_EXECVE)
    guest.emit_exit(a, 79)

    a.label("parent")
    a.mov_reg(19, 0)
    a.emit(0xF90003E0)  # kevent.ident = child pid
    notes = 0x20000000 | (0x80000000 if suspended else 0)  # NOTE_EXEC [+ NOTE_EXIT]
    vm.store(a, 31, (notes << 32) | 0x21FFFB, 8)  # ADD|CLEAR, PROC
    vm.store(a, 31, 0, 16)
    vm.store(a, 31, 0x5637, 24)
    call(a, SYS_KQUEUE)
    vm.success(a, "register", 5)
    a.movz(0, 5)
    a.add_imm(1, 31, 0)
    a.movz(2, 1)
    for reg in (3, 4, 5):
        a.movz(reg, 0)
    call(a, SYS_KEVENT)
    vm.success(a, "register")

    def send_bytes(count: int) -> None:
        a.movz(0, 4)
        a.add_imm(1, 31, 0)
        a.movz(2, count)
        call(a, SYS_WRITE)
        vm.success(a, "pipe", count)

    def wait_event(seconds: int, nanoseconds: int) -> None:
        vm.store(a, 31, seconds, 64)
        vm.store(a, 31, nanoseconds, 72)
        a.movz(0, 5)
        a.movz(1, 0)
        a.movz(2, 0)
        a.add_imm(3, 31, 32)
        a.movz(4, 1)
        a.add_imm(5, 31, 64)
        call(a, SYS_KEVENT)

    # Each image reads one byte. Preload both for START_SUSPENDED so the
    # replacement can exit immediately if the kernel ignores the flag.
    send_bytes(2 if suspended else 1)
    wait_event(3, 0)
    vm.success(a, "event", 1)
    a.ldr64(9, 31, 32)
    a.cmp_reg(9, 19)
    a.b_cond(guest.COND_NE, "event")
    a.emit(0xB9402FE9)  # ldr w9,[sp,#44]: fflags
    vm.equals(a, 9, 0x20000000, "event")  # reject coalesced NOTE_EXIT
    vm.check_word(a, 31, 56, 0x5637, "event")
    if suspended:
        if resume == SYS_KILL:
            # Existence probes must find a suspended process without waking it.
            a.mov_reg(0, 19)
            a.movz(1, 0)
            a.movz(2, 1)
            call(a, SYS_KILL)
            vm.success(a, "resume")
        # A single WNOHANG immediately after NOTE_EXEC could win the race
        # against an unsuspended child. Give it time to run, then check again
        # via wait4 in case an exit notification was missed.
        wait_event(0, 500_000_000)
        vm.success(a, "early_exit", 0)
        a.mov_reg(0, 19)
        a.movz(1, 0)
        a.movz(2, 1)  # WNOHANG
        a.movz(3, 0)
        call(a, SYS_WAIT4)
        vm.success(a, "early_exit", 0)
        a.mov_reg(0, 19)
        if resume == SYS_KILL:
            a.movz(1, 19)  # Darwin SIGCONT
            a.movz(2, 1)
        call(a, resume)
        vm.success(a, "resume")
    else:
        send_bytes(1)
    a.mov_reg(0, 19)
    a.add_imm(1, 31, 80)
    vm.store(a, 31, 0, 80)
    a.movz(2, 0)
    a.movz(3, 0)
    call(a, SYS_WAIT4)
    vm.success(a, "wait", None)
    if suspended:
        a.cmp_reg(0, 19)
        a.b_cond(guest.COND_NE, "wait")
    vm.check_word(a, 31, 80, 23 << 8, "wait")
    guest.emit_exit(a, 0)
    for status, label in enumerate(("pipe", "fork", "register", "event", "wait"), 73):
        a.label(label)
        guest.emit_exit(a, status)
    if suspended:
        a.label("early_exit")
        guest.emit_exit(a, 80)
        a.label("resume")
        guest.emit_exit(a, 81)
    a.label("target")
    a.raw(b"/bin/exec-child\0")
    return a.assemble()


def exec_child() -> bytes:
    a = guest.Arm64()
    sub_imm(a, 31, 31, 16)
    a.movz(0, 3)
    a.add_imm(1, 31, 0)
    a.movz(2, 1)
    call(a, SYS_READ)
    vm.success(a, "fail", 1)
    guest.emit_exit(a, 23)
    a.label("fail")
    guest.emit_exit(a, 78)
    return a.assemble()


def image(code: bytes) -> bytes:
    return dynamic.build_macho_image(
        code,
        [dynamic._lc_dylinker(dynamic.LC_LOAD_DYLINKER), dynamic._lc_main(dynamic.CODE_OFF)],
        filetype=dynamic.MH_EXECUTE,
        base=dynamic.MAIN_BASE,
        subtype=dynamic.CPU_SUBTYPE_ARM64E,
    )


def build_root(root: Path) -> None:
    trampoline = guest.Arm64()
    trampoline.mov_const(16, dynamic.MAIN_BASE + dynamic.CODE_OFF)
    dynamic._br(trampoline, 16)
    dyld = dynamic.build_dyld_macho((), code=trampoline.assemble())
    for rel, blob in (
        ("bin/app", image(build_app())),
        ("bin/maps", image(mapping_app())),
        ("bin/guarded", image(guarded_app())),
        ("bin/inherited", image(inherited_app())),
        ("bin/watch-exec", image(exec_watch(False))),
        ("bin/watch-setexec", image(exec_watch(True))),
        (SUSPENDED_APP.lstrip("/"), image(exec_watch(True, resume=SYS_PID_RESUME))),
        (CONTINUED_APP.lstrip("/"), image(exec_watch(True, resume=SYS_KILL))),
        ("bin/exec-child", image(exec_child())),
        ("usr/lib/dyld", dyld),
        ("test.txt", b"vfs-ok!\n"),
    ):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(blob)
    for rel in ("test.txt", "bin/inherited", "bin/exec-child", "usr/lib/dyld"):
        (root / rel).chmod(0o755)
    os.symlink("/test.txt", root / "link")
    os.symlink("missing", root / "dangling")


def run_suspended(command: list[str], *, timeout: float, **options) -> subprocess.CompletedProcess:
    # If NOTE_EXEC or resume fails, the suspended child can outlive the
    # runner and keep its output pipes open. Isolate just this test's group.
    with subprocess.Popen(command, start_new_session=True, **options) as proc:
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except BaseException:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise
        return subprocess.CompletedProcess(command, proc.returncode, stdout, stderr)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", type=Path, required=True)
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="unrosetta2-bsd-fs-") as tmp:
        root = Path(tmp)
        build_root(root)
        for app, writable in (("/bin/app", "0"), ("/bin/maps", "1"), ("/bin/guarded", "0"),
                              ("/bin/watch-exec", "0"), ("/bin/watch-setexec", "0"),
                              (SUSPENDED_APP, "0"), (CONTINUED_APP, "0")):
            run = run_suspended if app in (SUSPENDED_APP, CONTINUED_APP) else subprocess.run
            try:
                proc = run(
                    [str(args.runner), "--root", str(root), "--", app],
                    env={**os.environ, "CIDER_ARM64E_WRITABLE_ROOT": writable},
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=args.timeout,
                )
            except subprocess.TimeoutExpired:
                print(f"FAIL bsd_fs {app}: timed out")
                return 1
            if proc.returncode != 0 or proc.stdout:
                print(
                    f"FAIL bsd_fs {app}: exit={proc.returncode} stdout={proc.stdout!r} "
                    f"stderr={proc.stderr[-400:]!r}"
                )
                return 1
        if (root / "scratch").read_bytes() != (0xDEF).to_bytes(8, "little"):
            print("FAIL bsd_fs: shared mapping writeback did not reach the backing file")
            return 1
        print("PASS bsd_fs: proc_info_extended_id/open locks/fcntl/read/fstat64/lseek/close/EROFS/"
              "stat64/readlink/O_SEARCH/faccessat/getentropy/shm/sem/mmap/guarded fd/kqueue/fork/wait4/"
              "NOTE_EXEC on execve and SETEXEC/START_SUSPENDED + pid_resume and SIGCONT")
        return 0


if __name__ == "__main__":
    sys.exit(main())
