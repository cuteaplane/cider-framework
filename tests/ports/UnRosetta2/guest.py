#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""UnRosetta2 first-milestone ARM64 guest fixtures and acceptance harness.

Pure Python 3 stdlib (plus the A7 Mach-O fixture builder) with no Apple tools
or cross-assembler requirement.  Run every runner integration check with:

    python3 -B guest.py --runner <path/to/unrosetta2>

or emit the standalone hello Mach-O fixture with:

    python3 -B guest.py --out <path>
"""

from __future__ import annotations

import argparse
import dataclasses
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
A7_DIR = SCRIPT_DIR.parent / "A7"
if str(A7_DIR) not in sys.path:
    sys.path.insert(0, str(A7_DIR))
import make_macho as macho  # noqa: E402  (path-dependent import)

CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_ARM64_ALL = 0
CPU_SUBTYPE_ARM64E = 2
TEXT_BASE = macho.TEXT_BASE
GUEST_PAGE_SIZE = 0x4000  # UnRosetta2 guest VM page size (16 KiB).

# Darwin arm64 syscall numbers and errno values in the minimal surface.
SYS_EXIT = 1
SYS_WRITE = 4
SYS_INDIRECT = 0
DARWIN_EBADF = 9
DARWIN_EFAULT = 14
DARWIN_ENOSYS = 78

# ARM64 condition codes.
COND_NE = 1
COND_CS = 2  # carry set
COND_CC = 3  # carry clear
COND_EQ = 0

HELLO_BYTES = b"Hello, UnRosetta2!\n"
STACK_ARGS = ("alpha", "beta gamma")


# ---------------------------------------------------------------------------
# Tiny pure-Python ARM64 encoder for the guest instruction sequences.
# ---------------------------------------------------------------------------


class Arm64:
    """Emit a small, fixed subset of A64 with local labels and ADR fixups."""

    def __init__(self) -> None:
        self.buf = bytearray()
        self.labels: dict[str, int] = {}
        self._adr_fixups: list[tuple[int, str, int]] = []
        self._b_fixups: list[tuple[int, str]] = []
        self._bcond_fixups: list[tuple[int, str, int]] = []

    def emit(self, word: int) -> None:
        self.buf += struct.pack("<I", word & 0xFFFFFFFF)

    def raw(self, data: bytes) -> None:
        self.buf += data

    def label(self, name: str) -> None:
        if name in self.labels:
            raise ValueError(f"duplicate label: {name}")
        self.labels[name] = len(self.buf)

    def movz(self, rd: int, imm16: int, shift: int = 0) -> None:
        if not (0 <= imm16 <= 0xFFFF and 0 <= shift <= 48 and shift % 16 == 0):
            raise ValueError(f"invalid MOVZ imm={imm16:#x} shift={shift}")
        self.emit(
            0xD2800000
            | ((shift // 16) << 21)
            | (imm16 << 5)
            | (rd & 31)
        )

    def movk(self, rd: int, imm16: int, shift: int) -> None:
        if not (0 <= imm16 <= 0xFFFF and 0 <= shift <= 48 and shift % 16 == 0):
            raise ValueError(f"invalid MOVK imm={imm16:#x} shift={shift}")
        self.emit(
            0xF2800000
            | ((shift // 16) << 21)
            | (imm16 << 5)
            | (rd & 31)
        )

    def mov_const(self, rd: int, value: int) -> None:
        value &= 0xFFFFFFFFFFFFFFFF
        # Always four instructions so code size never depends on the value.
        self.movz(rd, value & 0xFFFF)
        for shift in (16, 32, 48):
            self.movk(rd, (value >> shift) & 0xFFFF, shift)

    def mov_reg(self, rd: int, rm: int) -> None:
        # ORR Xd, XZR, Xm
        self.emit(0xAA0003E0 | ((rm & 31) << 16) | (rd & 31))

    def add_imm(self, rd: int, rn: int, imm: int) -> None:
        if not 0 <= imm <= 0xFFF:
            raise ValueError(f"invalid ADD immediate: {imm}")
        self.emit(
            0x91000000 | (imm << 10) | ((rn & 31) << 5) | (rd & 31)
        )

    def cmp_imm(self, rn: int, imm: int) -> None:
        if not 0 <= imm <= 0xFFF:
            raise ValueError(f"invalid CMP immediate: {imm}")
        # SUBS XZR, Xn, #imm
        self.emit(0xF100001F | (imm << 10) | ((rn & 31) << 5))

    def cmp_reg(self, rn: int, rm: int) -> None:
        # SUBS XZR, Xn, Xm
        self.emit(0xEB00001F | ((rm & 31) << 16) | ((rn & 31) << 5))

    def mul(self, rd: int, rn: int, rm: int) -> None:
        # MADD Xd, Xn, Xm, XZR
        self.emit(
            0x9B000000
            | ((rm & 31) << 16)
            | (31 << 10)
            | ((rn & 31) << 5)
            | (rd & 31)
        )

    def ldr64(self, rt: int, rn: int, offset: int = 0) -> None:
        if offset < 0 or offset > 32760 or offset % 8 != 0:
            raise ValueError(f"invalid LDR offset: {offset}")
        self.emit(
            0xF9400000
            | ((offset // 8) << 10)
            | ((rn & 31) << 5)
            | (rt & 31)
        )

    def ldrb(self, rt: int, rn: int, offset: int = 0) -> None:
        if not 0 <= offset <= 0xFFF:
            raise ValueError(f"invalid LDRB offset: {offset}")
        self.emit(
            0x39400000 | (offset << 10) | ((rn & 31) << 5) | (rt & 31)
        )

    def adr(self, rd: int, label: str) -> None:
        off = len(self.buf)
        self.emit(0x10000000 | (rd & 31))
        self._adr_fixups.append((off, label, rd & 31))

    def b(self, label: str) -> None:
        off = len(self.buf)
        self.emit(0x14000000)
        self._b_fixups.append((off, label))

    def b_cond(self, cond: int, label: str) -> None:
        off = len(self.buf)
        self.emit(0x54000000 | (cond & 0xF))
        self._bcond_fixups.append((off, label, cond & 0xF))

    def svc(self, imm: int = 0x80) -> None:
        if not 0 <= imm <= 0xFFFF:
            raise ValueError(f"invalid SVC immediate: {imm}")
        self.emit(0xD4000001 | (imm << 5))

    def assemble(self) -> bytes:
        out = bytearray(self.buf)
        for off, label, rd in self._adr_fixups:
            delta = self.labels[label] - off
            if not -(1 << 20) <= delta < (1 << 20):
                raise ValueError(f"ADR out of range for {label}: {delta}")
            imm21 = delta & 0x1FFFFF
            word = (
                0x10000000
                | ((imm21 & 0x3) << 29)
                | (((imm21 >> 2) & 0x7FFFF) << 5)
                | rd
            )
            struct.pack_into("<I", out, off, word)
        for off, label in self._b_fixups:
            delta = self.labels[label] - off
            if delta % 4 != 0 or not -(1 << 27) <= delta < (1 << 27):
                raise ValueError(f"B out of range for {label}: {delta}")
            word = 0x14000000 | ((delta >> 2) & 0x03FFFFFF)
            struct.pack_into("<I", out, off, word)
        for off, label, cond in self._bcond_fixups:
            delta = self.labels[label] - off
            if delta % 4 != 0 or not -(1 << 20) <= delta < (1 << 20):
                raise ValueError(f"B.cond out of range for {label}: {delta}")
            word = (
                0x54000000
                | (((delta >> 2) & 0x7FFFF) << 5)
                | cond
            )
            struct.pack_into("<I", out, off, word)
        if len(out) % 4:
            out += b"\x00" * (4 - len(out) % 4)
        return bytes(out)


def emit_exit(a: Arm64, status: int) -> None:
    a.movz(16, SYS_EXIT)
    a.movz(0, status)
    a.svc()


def emit_write_imm(a: Arm64, fd: int, label: str, length: int) -> None:
    a.adr(1, label)
    a.movz(0, fd)
    a.movz(2, length)
    a.movz(16, SYS_WRITE)
    a.svc()


def emit_write_cstr(
    a: Arm64,
    ptr_reg: int,
    len_reg: int,
    cur_reg: int,
    prefix: str,
    fail_carry: str,
    fail_length: str,
) -> None:
    loop = f"{prefix}_loop"
    done = f"{prefix}_done"
    a.movz(len_reg, 0)
    a.mov_reg(cur_reg, ptr_reg)
    a.label(loop)
    a.ldrb(9, cur_reg)
    a.cmp_imm(9, 0)
    a.b_cond(COND_EQ, done)
    a.add_imm(cur_reg, cur_reg, 1)
    a.add_imm(len_reg, len_reg, 1)
    a.b(loop)
    a.label(done)
    a.movz(16, SYS_WRITE)
    a.movz(0, 1)
    a.mov_reg(1, ptr_reg)
    a.mov_reg(2, len_reg)
    a.svc()
    a.b_cond(COND_CS, fail_carry)
    a.cmp_reg(0, len_reg)
    a.b_cond(COND_NE, fail_length)


# ---------------------------------------------------------------------------
# Mach-O image construction (ARM64 thin, 16 KiB VM segments).
# ---------------------------------------------------------------------------


def arm64_options(**kwargs: object) -> macho.MachOOptions:
    opts: dict[str, object] = {
        "cputype": CPU_TYPE_ARM64,
        "cpusubtype": CPU_SUBTYPE_ARM64_ALL,
        "arch_kind": "arm64",
    }
    opts.update(kwargs)
    return macho.MachOOptions(**opts)


def build_padded_macho(
    code: bytes, opts: macho.MachOOptions | None = None
) -> bytes:
    """Build a Mach-O whose single __TEXT segment is padded to 16 KiB."""
    opts = opts if opts is not None else arm64_options()
    # Probe with a nonempty __const section so the load-command layout matches
    # the final build, then pad __const with zeros up to a 16 KiB file.
    probe = macho.build_macho(code, b"\x00", opts)
    used = len(probe) - 1
    target = (
        (used + GUEST_PAGE_SIZE - 1) // GUEST_PAGE_SIZE
    ) * GUEST_PAGE_SIZE
    padding = target - used
    if padding <= 0:
        padding += GUEST_PAGE_SIZE
    image = macho.build_macho(code, b"\x00" * padding, opts)
    if len(image) != used + padding or len(image) % GUEST_PAGE_SIZE != 0:
        raise AssertionError("failed to pad Mach-O fixture to 16 KiB")
    return image


def build_padded_arm64(code: bytes, **kwargs: object) -> bytes:
    return build_padded_macho(code, arm64_options(**kwargs))


# ---------------------------------------------------------------------------
# Guest programs.
# ---------------------------------------------------------------------------


def hello_code() -> bytes:
    a = Arm64()
    emit_write_imm(a, 1, "msg", len(HELLO_BYTES))
    emit_exit(a, 0)
    a.label("msg")
    a.raw(HELLO_BYTES)
    return a.assemble()


def build_hello() -> bytes:
    return build_padded_arm64(hello_code())


def build_write_success() -> bytes:
    msg = b"write ok\n"
    a = Arm64()
    failures: dict[str, int] = {}

    def fail(name: str, status: int) -> str:
        failures[name] = status
        return name

    # Seed carry set so a successful write must actively clear it.
    a.cmp_reg(0, 0)
    emit_write_imm(a, 1, "msg", len(msg))
    a.b_cond(COND_CS, fail("fail_carry", 10))
    a.cmp_imm(0, len(msg))
    a.b_cond(COND_NE, fail("fail_length", 11))
    emit_exit(a, 0)

    for name, status in failures.items():
        a.label(name)
        emit_exit(a, status)
    a.label("msg")
    a.raw(msg)
    return build_padded_arm64(a.assemble())


def build_computed_status() -> bytes:
    a = Arm64()
    a.movz(0, 6)
    a.movz(1, 7)
    a.mul(0, 0, 1)  # x0 = 42
    a.movz(16, SYS_EXIT)
    a.svc()
    # No __PAGEZERO exercises the optional-pagezero segment layout.
    return build_padded_arm64(a.assemble(), include_pagezero=False)


def build_alternate_content() -> bytes:
    out_msg = b"alternate stdout\n"
    err_msg = b"alternate stderr\n"
    a = Arm64()
    failures: dict[str, int] = {}

    def fail(name: str, status: int) -> str:
        failures[name] = status
        return name

    a.cmp_reg(0, 0)
    emit_write_imm(a, 1, "out_msg", len(out_msg))
    a.b_cond(COND_CS, fail("fail_out_carry", 20))
    a.cmp_imm(0, len(out_msg))
    a.b_cond(COND_NE, fail("fail_out_len", 21))

    a.cmp_reg(0, 0)
    emit_write_imm(a, 2, "err_msg", len(err_msg))
    a.b_cond(COND_CS, fail("fail_err_carry", 22))
    a.cmp_imm(0, len(err_msg))
    a.b_cond(COND_NE, fail("fail_err_len", 23))
    emit_exit(a, 0)

    for name, status in failures.items():
        a.label(name)
        emit_exit(a, status)
    a.label("out_msg")
    a.raw(out_msg)
    a.label("err_msg")
    a.raw(err_msg)
    return build_padded_arm64(a.assemble())


def build_stack_argc_argv() -> bytes:
    a = Arm64()
    failures: dict[str, int] = {}

    def fail(name: str, status: int) -> str:
        failures[name] = status
        return name

    argc = 1 + len(STACK_ARGS)

    # [sp] == argc; argv[argc] == NULL; empty envp[] and apple[] terminators.
    a.ldr64(19, 31, 0)
    a.cmp_imm(19, argc)
    a.b_cond(COND_NE, fail("fail_argc", 30))
    for offset, status, name in (
        (8 * (argc + 1), 31, "fail_argv_terminator"),
        (8 * (argc + 2), 32, "fail_env_terminator"),
        (8 * (argc + 3), 33, "fail_apple_terminator"),
    ):
        a.ldr64(9, 31, offset)
        a.cmp_imm(9, 0)
        a.b_cond(COND_NE, fail(name, status))

    # argv[0] (macho path), argv[1], argv[2] must be present.
    for index, (offset, reg) in enumerate(
        ((8, 20), (16, 21), (24, 22))
    ):
        a.ldr64(reg, 31, offset)
        a.cmp_imm(reg, 0)
        a.b_cond(
            COND_EQ,
            fail(f"fail_argv{index}_null", 34 + index),
        )

    for index, ptr_reg in enumerate((20, 21, 22)):
        emit_write_cstr(
            a,
            ptr_reg,
            23,
            24,
            f"argv{index}",
            fail(f"fail_argv{index}_carry", 40 + index * 2),
            fail(f"fail_argv{index}_length", 41 + index * 2),
        )
        a.cmp_reg(0, 0)
        a.adr(1, "newline")
        a.movz(0, 1)
        a.movz(2, 1)
        a.movz(16, SYS_WRITE)
        a.svc()
        a.b_cond(COND_CS, fail(f"fail_nl{index}_carry", 50 + index * 2))
        a.cmp_imm(0, 1)
        a.b_cond(COND_NE, fail(f"fail_nl{index}_length", 51 + index * 2))

    emit_exit(a, 0)

    for name, status in failures.items():
        a.label(name)
        emit_exit(a, status)
    a.label("newline")
    a.raw(b"\n")
    return build_padded_arm64(a.assemble())


def build_efault_unmapped() -> bytes:
    a = Arm64()
    failures: dict[str, int] = {}

    def fail(name: str, status: int) -> str:
        failures[name] = status
        return name

    a.movz(1, 0x1000)  # inside unmapped __PAGEZERO
    a.movz(0, 1)
    a.movz(2, 1)
    a.movz(16, SYS_WRITE)
    a.svc()
    a.b_cond(COND_CC, fail("fail_no_carry", 60))
    a.cmp_imm(0, DARWIN_EFAULT)
    a.b_cond(COND_NE, fail("fail_errno", 61))
    emit_exit(a, 0)

    for name, status in failures.items():
        a.label(name)
        emit_exit(a, status)
    return build_padded_arm64(a.assemble())


def build_efault_crossing() -> bytes:
    def make_code(seg_end: int) -> bytes:
        a = Arm64()
        failures: dict[str, int] = {}

        def fail(name: str, status: int) -> str:
            failures[name] = status
            return name

        # The last two bytes of the readable segment are valid zero padding.
        a.cmp_reg(0, 0)
        a.mov_const(1, seg_end - 2)
        a.movz(0, 1)
        a.movz(2, 2)
        a.movz(16, SYS_WRITE)
        a.svc()
        a.b_cond(COND_CS, fail("fail_tail_carry", 60))
        a.cmp_imm(0, 2)
        a.b_cond(COND_NE, fail("fail_tail_length", 61))

        # The same start pointer with a length crossing the segment end must
        # fail with EFAULT and must not emit the readable prefix.
        a.mov_const(1, seg_end - 2)
        a.movz(0, 1)
        a.movz(2, 4)
        a.movz(16, SYS_WRITE)
        a.svc()
        a.b_cond(COND_CC, fail("fail_no_carry", 62))
        a.cmp_imm(0, DARWIN_EFAULT)
        a.b_cond(COND_NE, fail("fail_errno", 63))
        emit_exit(a, 0)

        for name, status in failures.items():
            a.label(name)
            emit_exit(a, status)
        return a.assemble()

    probe_image = build_padded_arm64(make_code(TEXT_BASE + GUEST_PAGE_SIZE))
    seg_end = TEXT_BASE + len(probe_image)
    image = build_padded_arm64(make_code(seg_end))
    if len(image) != len(probe_image):
        raise AssertionError("crossing fixture size changed between passes")
    return image


def build_bad_fd() -> bytes:
    msg = b"bad fd must not print\n"
    a = Arm64()
    failures: dict[str, int] = {}

    def fail(name: str, status: int) -> str:
        failures[name] = status
        return name

    emit_write_imm(a, 3, "msg", len(msg))
    a.b_cond(COND_CC, fail("fail_no_carry", 60))
    a.cmp_imm(0, DARWIN_EBADF)
    a.b_cond(COND_NE, fail("fail_errno", 61))
    emit_exit(a, 0)

    for name, status in failures.items():
        a.label(name)
        emit_exit(a, status)
    a.label("msg")
    a.raw(msg)
    return build_padded_arm64(a.assemble())


def build_unknown_syscall() -> bytes:
    a = Arm64()
    failures: dict[str, int] = {}

    def fail(name: str, status: int) -> str:
        failures[name] = status
        return name

    a.movz(16, 1000)
    a.svc()
    a.b_cond(COND_CC, fail("fail_no_carry", 60))
    a.cmp_imm(0, DARWIN_ENOSYS)
    a.b_cond(COND_NE, fail("fail_errno", 61))
    emit_exit(a, 0)

    for name, status in failures.items():
        a.label(name)
        emit_exit(a, status)
    return build_padded_arm64(a.assemble())


def build_indirect_syscall() -> bytes:
    msg = b"indirect\n"
    a = Arm64()
    failures: dict[str, int] = {}

    def fail(name: str, status: int) -> str:
        failures[name] = status
        return name

    # X16=0 indirect write: x0=4, x1=1, x2=buf, x3=len.
    a.cmp_reg(0, 0)
    a.adr(2, "msg")
    a.movz(1, 1)
    a.movz(0, SYS_WRITE)
    a.movz(3, len(msg))
    a.movz(16, SYS_INDIRECT)
    a.svc()
    a.b_cond(COND_CS, fail("fail_write_carry", 60))
    a.cmp_imm(0, len(msg))
    a.b_cond(COND_NE, fail("fail_write_length", 61))

    # X16=0 indirect exit(0): x0=1, x1=0.
    a.movz(1, 0)
    a.movz(0, SYS_EXIT)
    a.movz(16, SYS_INDIRECT)
    a.svc()

    for name, status in failures.items():
        a.label(name)
        emit_exit(a, status)
    a.label("msg")
    a.raw(msg)
    return build_padded_arm64(a.assemble())


def build_wrong_svc() -> bytes:
    a = Arm64()
    a.movz(16, SYS_EXIT)
    a.movz(0, 0)
    a.svc(0x81)
    # If a wrong SVC is mistakenly dispatched and returns, exit 0 so the
    # harness observes a clean guest status instead of the expected failure.
    emit_exit(a, 0)
    return build_padded_arm64(a.assemble())


def build_stack_memory() -> bytes:
    a = Arm64()
    a.mov_const(5, int.from_bytes(b"stack ok", "little"))
    a.emit(0xD10043E1)  # sub x1, sp, #16
    a.emit(0xF9000025)  # str x5, [x1]
    a.ldr64(6, 1)
    a.cmp_reg(5, 6)
    a.b_cond(COND_NE, "fail")
    a.movz(0, 1)
    a.movz(2, 8)
    a.movz(16, SYS_WRITE)
    a.svc()
    emit_exit(a, 0)
    a.label("fail")
    emit_exit(a, 60)
    return build_padded_arm64(a.assemble())


def build_memory_fault(op: int) -> bytes:
    a = Arm64()
    a.adr(5, "code")  # RX, not writable
    a.movz(6, 0)  # unmapped
    a.add_imm(7, 31, 0)  # SP, not executable
    a.label("code")
    a.emit(op)
    emit_exit(a, 0)  # a fault must stop before the following syscall
    return build_padded_arm64(a.assemble())


def build_infinite_loop() -> bytes:
    a = Arm64()
    a.emit(0x14000000)  # b .
    return build_padded_arm64(a.assemble())


# ---------------------------------------------------------------------------
# Invalid images.
# ---------------------------------------------------------------------------


def build_invalid_wrong_arch() -> bytes:
    # x86_64 header; the body does not matter because loading must reject it.
    code = struct.pack("<I", 0xD2800000)
    return build_padded_macho(code, macho.MachOOptions())


def build_invalid_arm64e() -> bytes:
    return build_padded_arm64(
        hello_code(), cpusubtype=CPU_SUBTYPE_ARM64E
    )


def build_invalid_fat() -> bytes:
    slice_data = build_hello()
    header = struct.pack(">II", 0xCAFEBABE, 1)
    arch = struct.pack(
        ">IIIII",
        CPU_TYPE_ARM64,
        CPU_SUBTYPE_ARM64_ALL,
        0x1000,
        len(slice_data),
        12,
    )
    prefix = header + arch
    if len(prefix) > 0x1000:
        raise AssertionError("FAT header exceeds slice offset")
    return prefix + b"\x00" * (0x1000 - len(prefix)) + slice_data


def build_invalid_malformed_bounds() -> bytes:
    return build_padded_arm64(
        hello_code(), text_filesize_override=0x8000
    )


def build_invalid_nonexec() -> bytes:
    return build_padded_arm64(
        hello_code(),
        text_initprot=macho.VM_PROT_READ,
        text_maxprot=macho.VM_PROT_READ,
    )


def build_invalid_dylinker() -> bytes:
    return build_padded_arm64(
        hello_code(), extra_commands=[macho.make_dylinker_command()]
    )


def build_invalid_lc_main() -> bytes:
    return build_padded_arm64(
        hello_code(), extra_commands=[make_lc_main_command()]
    )


def make_lc_main_command() -> bytes:
    return struct.pack("<IIQQ", 0x80000028, 24, 0, 0)


# ---------------------------------------------------------------------------
# Harness.
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Case:
    name: str
    description: str
    image: str | None
    guest_args: tuple[str, ...] = ()
    status: int = 0
    stdout: bytes = b""
    stderr_nonempty: bool = False
    stderr_contains: bytes | None = None


@dataclasses.dataclass(frozen=True)
class CaseResult:
    name: str
    ok: bool
    detail: str = ""


def build_images() -> dict[str, bytes]:
    return {
        "hello": build_hello(),
        "write_success": build_write_success(),
        "computed_status": build_computed_status(),
        "alternate_content": build_alternate_content(),
        "stack_argc_argv": build_stack_argc_argv(),
        "efault_unmapped": build_efault_unmapped(),
        "efault_crossing": build_efault_crossing(),
        "bad_fd": build_bad_fd(),
        "unknown_syscall": build_unknown_syscall(),
        "indirect_syscall": build_indirect_syscall(),
        "wrong_svc": build_wrong_svc(),
        "infinite_loop": build_infinite_loop(),
        "stack_memory": build_stack_memory(),
        "write_rx": build_memory_fault(0xF90000A0),  # str x0, [x5]
        "read_unmapped": build_memory_fault(0xF94000C0),  # ldr x0, [x6]
        "execute_stack": build_memory_fault(0xD61F00E0),  # br x7
        "invalid_wrong_arch": build_invalid_wrong_arch(),
        "invalid_arm64e": build_invalid_arm64e(),
        "invalid_fat": build_invalid_fat(),
        "invalid_malformed_bounds": build_invalid_malformed_bounds(),
        "invalid_nonexec": build_invalid_nonexec(),
        "invalid_dylinker": build_invalid_dylinker(),
        "invalid_lc_main": build_invalid_lc_main(),
    }


def build_cases() -> list[Case]:
    stack_path = "/stack_argc_argv.macho"
    stack_stdout = (
        "\n".join((stack_path,) + STACK_ARGS) + "\n"
    ).encode()

    return [
        Case(
            "usage",
            "runner without a Mach-O argument exits 2",
            None,
            status=2,
            stderr_nonempty=True,
        ),
        Case(
            "hello",
            "write Hello, UnRosetta2! and exit 0",
            "hello",
            stdout=HELLO_BYTES,
        ),
        Case(
            "write_success",
            "write returns length with carry clear even after carry was set",
            "write_success",
            stdout=b"write ok\n",
        ),
        Case(
            "computed_status",
            "computed nonzero guest exit status is passed through (no PAGEZERO)",
            "computed_status",
            status=42,
        ),
        Case(
            "alternate_content",
            "alternate fd 1 content plus fd 2 writes reach stderr",
            "alternate_content",
            stdout=b"alternate stdout\n",
            stderr_contains=b"alternate stderr\n",
        ),
        Case(
            "stack_argc_argv",
            "initial SP holds argc, argv incl path, NULL, empty env and apple",
            "stack_argc_argv",
            guest_args=STACK_ARGS,
            stdout=stack_stdout,
        ),
        Case(
            "efault_unmapped",
            "write from an unmapped pointer returns EFAULT with carry set",
            "efault_unmapped",
        ),
        Case(
            "efault_crossing",
            "write crossing the readable segment end returns EFAULT atomically",
            "efault_crossing",
            stdout=b"\x00\x00",
        ),
        Case(
            "bad_fd",
            "write to fd 3 returns EBADF with carry set",
            "bad_fd",
        ),
        Case(
            "unknown_syscall",
            "unknown syscall returns ENOSYS (78) with carry set",
            "unknown_syscall",
        ),
        Case(
            "indirect_syscall",
            "X16=0 indirect write and exit dispatch with shifted arguments",
            "indirect_syscall",
            stdout=b"indirect\n",
        ),
        Case(
            "wrong_svc",
            "svc with an immediate other than #0x80 is an execution failure",
            "wrong_svc",
            status=4,
            stderr_nonempty=True,
        ),
        Case(
            "infinite_loop",
            "guest that never exits terminates as an execution failure",
            "infinite_loop",
            status=4,
            stderr_nonempty=True,
        ),
        Case("stack_memory", "guest stores are visible to loads and write", "stack_memory",
             stdout=b"stack ok"),
        Case("write_rx", "store to RX faults before exit", "write_rx", status=4, stderr_nonempty=True),
        Case("read_unmapped", "load from PAGEZERO faults before exit", "read_unmapped",
             status=4, stderr_nonempty=True),
        Case("execute_stack", "instruction fetch from RW stack faults", "execute_stack",
             status=4, stderr_nonempty=True),
        Case(
            "invalid_wrong_arch",
            "x86_64 Mach-O image is rejected as invalid",
            "invalid_wrong_arch",
            status=1,
            stderr_nonempty=True,
        ),
        Case(
            "invalid_arm64e",
            "arm64e CPU subtype image is rejected as invalid",
            "invalid_arm64e",
            status=1,
            stderr_nonempty=True,
        ),
        Case(
            "invalid_fat",
            "FAT container is rejected even with an arm64 slice",
            "invalid_fat",
            status=1,
            stderr_nonempty=True,
        ),
        Case(
            "invalid_malformed_bounds",
            "segment filesize beyond vmsize and file bounds is rejected",
            "invalid_malformed_bounds",
            status=1,
            stderr_nonempty=True,
        ),
        Case(
            "invalid_nonexec",
            "non-executable entry segment is rejected as invalid",
            "invalid_nonexec",
            status=1,
            stderr_nonempty=True,
        ),
        Case(
            "invalid_dylinker",
            "image with LC_LOAD_DYLINKER is rejected as invalid",
            "invalid_dylinker",
            status=1,
            stderr_nonempty=True,
        ),
        Case(
            "invalid_lc_main",
            "image with LC_MAIN is rejected as invalid",
            "invalid_lc_main",
            status=1,
            stderr_nonempty=True,
        ),
    ]


def run_case(
    runner: Path, session: Path | None, case: Case, timeout: float
) -> CaseResult:
    cmd = [str(runner)]
    if case.image is not None:
        assert session is not None
        cmd.extend(
            ["--session-dir", str(session), "--", f"/{case.image}.macho"]
        )
    cmd.extend(case.guest_args)
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return CaseResult(
            case.name, False, f"timed out after {timeout:g}s"
        )
    except OSError as exc:
        return CaseResult(case.name, False, f"could not start runner: {exc}")

    problems: list[str] = []
    if proc.returncode != case.status:
        problems.append(
            f"exit {proc.returncode} (expected {case.status})"
        )
    if proc.stdout != case.stdout:
        problems.append(
            f"stdout {proc.stdout!r} (expected {case.stdout!r})"
        )
    if case.stderr_nonempty and not proc.stderr:
        problems.append("stderr was empty")
    if (
        case.stderr_contains is not None
        and case.stderr_contains not in proc.stderr
    ):
        problems.append(
            f"stderr did not contain {case.stderr_contains!r}"
        )
    return CaseResult(case.name, not problems, "; ".join(problems))


def run_suite(runner: Path, timeout: float) -> int:
    if not runner.exists():
        print(f"guest.py: runner not found: {runner}", file=sys.stderr)
        return 1
    images = build_images()
    with tempfile.TemporaryDirectory(prefix="unrosetta2-") as tmp:
        root = Path(tmp).resolve()
        cases = build_cases()
        results = []
        for case in cases:
            session: Path | None = None
            if case.image is not None:
                session = root / f"cider-guest-{case.name}"
                session.mkdir(mode=0o700, exist_ok=True)
                session.chmod(0o700)
                guest_root = session / "root"
                guest_root.mkdir(mode=0o700, parents=True, exist_ok=True)
                guest_root.chmod(0o700)
                (guest_root / f"{case.image}.macho").write_bytes(
                    images[case.image]
                )
            results.append(run_case(runner, session, case, timeout))

    failed = 0
    for case, result in zip(cases, results):
        if result.ok:
            print(f"PASS {case.name}: {case.description}")
        else:
            failed += 1
            print(
                f"FAIL {case.name}: {case.description} -- {result.detail}"
            )
    passed = len(results) - failed
    print(f"{passed}/{len(results)} cases passed")
    return 0 if failed == 0 else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="UnRosetta2 ARM64 guest fixture generator and harness"
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--runner", type=Path, help="path to the unrosetta2 runner"
    )
    mode.add_argument(
        "--out", type=Path, help="write the standalone hello Mach-O fixture"
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="per-case timeout in seconds (default: 10)",
    )
    args = parser.parse_args(argv)

    if args.out is not None:
        try:
            args.out.write_bytes(build_hello())
        except OSError as exc:
            print(f"guest.py: cannot write {args.out}: {exc}", file=sys.stderr)
            return 1
        return 0

    if not args.timeout > 0:
        parser.error("--timeout must be positive")
    return run_suite(args.runner, args.timeout)


if __name__ == "__main__":
    sys.exit(main())
