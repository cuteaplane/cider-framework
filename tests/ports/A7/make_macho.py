#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Cider Framework Phase 1A A7: static Mach-O fixture generator and self-check.

Generates minimal, dynamically-independent x86_64 Mach-O 64 executables (plus
negative and extended runtime fixtures) using pure Python without any macOS SDK
or Apple-proprietary tools.

- `hello.S` is assembled with host GNU `as --64` when available; its `.text`
  bytes are extracted with a tiny pure-Python ELF64 reader and wrapped into a
  static Mach-O (`__PAGEZERO`, `__TEXT`, `LC_UNIXTHREAD` /
  `x86_THREAD_STATE64`). A pure-Python bytecode fallback is built in as well.
- Extended/negative fixtures (bad syscall CF path, unknown syscall, six-register
  `mmap`, truncated file, arm64 image, dylinker image, non-executable entry,
  bounds violation) are assembled in pure Python.
- Every generated file is re-read from disk and structurally validated:
  `MH_MAGIC_64`, `CPU_TYPE_X86_64`, 4 KiB page alignment, segment/section
  bounds, absence of dynamic commands, and entry `rip` inside executable
  `__TEXT`.
"""

from __future__ import annotations

import argparse
import dataclasses
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[2]
DEFAULT_OUT_DIR = REPO_ROOT / "build" / "a7"
HELLO_PATH = SCRIPT_DIR / "hello.S"
PROCESS_START_PATH = SCRIPT_DIR / "process_start.S"

PAGE_SIZE = 4096
TEXT_BASE = 0x100000000
PAGEZERO_SIZE = 0x100000000

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_X86_64_ALL = 3
CPU_SUBTYPE_ARM64_ALL = 0
MH_EXECUTE = 2
MH_NOUNDEFS = 0x1

LC_SEGMENT_64 = 0x19
LC_UNIXTHREAD = 0x05
LC_LOAD_DYLINKER = 0x0E
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_LAZY_LOAD_DYLIB = 0x20
LC_LOAD_UPWARD_DYLIB = 0x80000023
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
LC_DYLD_ENVIRONMENT = 0x27
LC_MAIN = 0x80000028
LC_DYLD_EXPORTS_TRIE = 0x80000033
LC_DYLD_CHAINED_FIXUPS = 0x80000034

UNSUPPORTED_DYNAMIC_COMMANDS = {
    LC_LOAD_DYLINKER,
    LC_LOAD_DYLIB,
    LC_LOAD_WEAK_DYLIB,
    LC_REEXPORT_DYLIB,
    LC_LAZY_LOAD_DYLIB,
    LC_LOAD_UPWARD_DYLIB,
    LC_DYLD_INFO,
    LC_DYLD_INFO_ONLY,
    LC_DYLD_ENVIRONMENT,
    LC_MAIN,
    LC_DYLD_EXPORTS_TRIE,
    LC_DYLD_CHAINED_FIXUPS,
}

VM_PROT_NONE = 0
VM_PROT_READ = 1
VM_PROT_WRITE = 2
VM_PROT_EXECUTE = 4

S_ATTR_PURE_INSTRUCTIONS = 0x80000000
S_ATTR_SOME_INSTRUCTIONS = 0x00000400

# Darwin x86_64 BSD syscall numbers (class 0x02 in bits 24..31).
BSD_EXIT = 0x2000001
BSD_WRITE = 0x2000004
BSD_MMAP = 0x20000C5  # 197

HELLO_BYTES = b"Hello, Cider\n"
SIX_REGS_BYTES = b"6regs ok\n"
PROCESS_START_CONST = b"argc=\nargv0=\n"


def align_up(value: int, alignment: int) -> int:
    if alignment <= 0:
        raise ValueError("alignment must be positive")
    return (value + alignment - 1) & ~(alignment - 1)


def pad16(name: str) -> bytes:
    raw = name.encode("ascii")
    if len(raw) > 16:
        raise ValueError(f"Mach-O 16-byte name too long: {name!r}")
    return raw.ljust(16, b"\x00")


def x86_64_thread_state(rip: int, rsp: int = 0) -> bytes:
    # x86_thread_state64_t: 21 uint64_t fields in mach/i386/thread_status.h order.
    regs = [0] * 21
    regs[7] = rsp       # __rsp (guest stack is planned by ImagePlan/EnterRequest)
    regs[16] = rip      # __rip
    regs[17] = 0x202    # __rflags: IF=1, reserved bit 1 set
    regs[18] = 0x2B     # __cs: user 64-bit code selector
    return struct.pack("<21Q", *regs)


def arm64_thread_state(pc: int) -> bytes:
    # arm_thread_state64_t: x[29], fp, lr, sp, pc, cpsr, pad (68 uint32 words).
    return struct.pack("<29Q4Q2I", *([0] * 29), 0, 0, 0, pc, 0, 0)


@dataclasses.dataclass
class MachOOptions:
    cputype: int = CPU_TYPE_X86_64
    cpusubtype: int = CPU_SUBTYPE_X86_64_ALL
    arch_kind: str = "x86_64"
    include_pagezero: bool = True
    include_thread: bool = True
    text_initprot: int = VM_PROT_READ | VM_PROT_EXECUTE
    text_maxprot: int = VM_PROT_READ | VM_PROT_EXECUTE
    extra_commands: list[bytes] = dataclasses.field(default_factory=list)
    text_filesize_override: int | None = None


def make_dylinker_command(path: str = "/usr/lib/dyld") -> bytes:
    name = path.encode("ascii") + b"\x00"
    name_offset = 12  # sizeof(dylinker_command) header up to name.offset
    cmdsize = align_up(name_offset + len(name), 8)
    cmd = struct.pack("<III", LC_LOAD_DYLINKER, cmdsize, name_offset) + name
    cmd += b"\x00" * (cmdsize - len(cmd))
    return cmd


def build_macho(code: bytes, const: bytes = b"", opts: MachOOptions | None = None) -> bytes:
    opts = opts or MachOOptions()
    sections: list[tuple[str, bytes, int, int]] = [
        ("__text", code, 4, S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS),
    ]
    if const:
        sections.append(("__const", const, 0, 0))

    pagezero_cmd_size = 72 if opts.include_pagezero else 0
    text_cmd_size = 72 + 80 * len(sections)
    thread_state_sample = b""
    if opts.include_thread:
        thread_state_sample = (
            x86_64_thread_state(0) if opts.arch_kind == "x86_64" else arm64_thread_state(0)
        )
    thread_cmd_size = 16 + len(thread_state_sample) if opts.include_thread else 0
    extra_size = sum(len(c) for c in opts.extra_commands)
    sizeofcmds = pagezero_cmd_size + text_cmd_size + thread_cmd_size + extra_size
    ncmds = (
        (1 if opts.include_pagezero else 0)
        + 1
        + (1 if opts.include_thread else 0)
        + len(opts.extra_commands)
    )

    text_off = align_up(32 + sizeofcmds, 16)
    const_off = text_off + len(code)
    file_len = const_off + len(const)
    vmsize = align_up(file_len, PAGE_SIZE)
    filesize = opts.text_filesize_override if opts.text_filesize_override is not None else file_len
    entry_va = TEXT_BASE + text_off

    cmds = bytearray()
    if opts.include_pagezero:
        cmds += struct.pack(
            "<II16sQQQQiiII",
            LC_SEGMENT_64,
            72,
            pad16("__PAGEZERO"),
            0,
            PAGEZERO_SIZE,
            0,
            0,
            0,
            0,
            0,
            0,
        )

    sec_bytes = bytearray()
    for name, payload, align_pow, sec_flags in sections:
        if name == "__text":
            addr = TEXT_BASE + text_off
            offset = text_off
        else:
            addr = TEXT_BASE + const_off
            offset = const_off
        sec_bytes += struct.pack(
            "<16s16sQQIIIIIIII",
            pad16(name),
            pad16("__TEXT"),
            addr,
            len(payload),
            offset,
            align_pow,
            0,
            0,
            sec_flags,
            0,
            0,
            0,
        )

    cmds += struct.pack(
        "<II16sQQQQiiII",
        LC_SEGMENT_64,
        text_cmd_size,
        pad16("__TEXT"),
        TEXT_BASE,
        vmsize,
        0,
        filesize,
        opts.text_maxprot,
        opts.text_initprot,
        len(sections),
        0,
    )
    cmds += sec_bytes
    for extra in opts.extra_commands:
        cmds += extra

    if opts.include_thread:
        if opts.arch_kind == "x86_64":
            state = x86_64_thread_state(entry_va)
            cmds += struct.pack("<IIII", LC_UNIXTHREAD, 16 + len(state), 4, 42) + state
        else:
            state = arm64_thread_state(entry_va)
            cmds += struct.pack("<IIII", LC_UNIXTHREAD, 16 + len(state), 6, 68) + state

    if len(cmds) != sizeofcmds:
        raise AssertionError(f"load commands size {len(cmds)} != sizeofcmds {sizeofcmds}")

    header = struct.pack(
        "<8I",
        MH_MAGIC_64,
        opts.cputype,
        opts.cpusubtype,
        MH_EXECUTE,
        ncmds,
        sizeofcmds,
        MH_NOUNDEFS,
        0,
    )
    out = header + bytes(cmds)
    out += b"\x00" * (text_off - len(out))
    out += code + const
    if len(out) != file_len:
        raise AssertionError(f"built file length {len(out)} != expected {file_len}")
    return out


# ---------------------------------------------------------------------------
# Pure-Python x86_64 encoder for tiny runtime fixtures.
# ---------------------------------------------------------------------------

REG64 = {
    "rax": 0, "rcx": 1, "rdx": 2, "rbx": 3, "rsp": 4, "rbp": 5, "rsi": 6, "rdi": 7,
    "r8": 8, "r9": 9, "r10": 10, "r11": 11, "r12": 12, "r13": 13, "r14": 14, "r15": 15,
}
REG32 = {
    "eax": 0, "ecx": 1, "edx": 2, "ebx": 3, "esp": 4, "ebp": 5, "esi": 6, "edi": 7,
    "r8d": 8, "r9d": 9, "r10d": 10, "r11d": 11, "r12d": 12, "r13d": 13, "r14d": 14, "r15d": 15,
}


def _rex(w: bool, r: int = 0, x: int = 0, b: int = 0) -> int:
    return (
        0x40
        | (0x08 if w else 0)
        | (((r >> 3) & 1) << 2)
        | (((x >> 3) & 1) << 1)
        | ((b >> 3) & 1)
    )


class CodeBuilder:
    def __init__(self) -> None:
        self.buf = bytearray()
        self.labels: dict[str, int] = {}
        self.jcc_fixups: list[tuple[int, str]] = []
        self.lea_fixups: list[tuple[int, int, int]] = []

    def label(self, name: str) -> None:
        if name in self.labels:
            raise ValueError(f"duplicate label {name}")
        self.labels[name] = len(self.buf)

    def raw(self, data: bytes) -> None:
        self.buf += data

    def mov_r64_imm32(self, reg: str, imm: int) -> None:
        r = REG64[reg]
        self.buf += bytes([_rex(True, 0, 0, r), 0xC7, 0xC0 | (r & 7)])
        self.buf += struct.pack("<I", imm & 0xFFFFFFFF)

    def mov_r64_r64(self, dst: str, src: str) -> None:
        d, s = REG64[dst], REG64[src]
        self.buf += bytes([_rex(True, s, 0, d), 0x89, 0xC0 | ((s & 7) << 3) | (d & 7)])

    def xor_r32_self(self, reg: str) -> None:
        r = REG32[reg]
        rex = _rex(False, r, 0, r)
        if rex != 0x40:
            self.buf.append(rex)
        self.buf += bytes([0x31, 0xC0 | ((r & 7) << 3) | (r & 7)])

    def movzx_r32_from_r8_low(self, dst32: str, src32: str) -> None:
        d, s = REG32[dst32], REG32[src32]
        rex = _rex(False, d, 0, s)
        if rex != 0x40:
            self.buf.append(rex)
        self.buf += bytes([0x0F, 0xB6, 0xC0 | ((d & 7) << 3) | (s & 7)])

    def _modrm_disp(self, base_reg: int, disp: int) -> tuple[int, bytes]:
        if -128 <= disp <= 127:
            mod = 0 if disp == 0 else 1
            disp_bytes = b"" if disp == 0 else struct.pack("<b", disp)
        else:
            mod, disp_bytes = 2, struct.pack("<i", disp)
        if (base_reg & 7) == 5 and mod == 0:
            # rbp/r13 with mod=00 encodes RIP-relative; force disp8=0 instead.
            mod, disp_bytes = 1, b"\x00"
        return mod, disp_bytes

    def _modrm_mem(self, base_reg: int, disp: int) -> tuple[int, bytes, bytes]:
        mod, disp_bytes = self._modrm_disp(base_reg, disp)
        rm = base_reg & 7
        sib = b""
        if rm == 4:
            # rsp/r12 base requires SIB: scale=0, index=none(4), base=4 (+REX.B)
            sib = bytes([0x24])
        return mod, sib, disp_bytes

    def mov_rm32_imm32(self, base: str, disp: int, imm: int) -> None:
        b = REG64[base]
        mod, disp_bytes = self._modrm_disp(b, disp)
        rex = _rex(False, 0, 0, b)
        if rex != 0x40:
            self.buf.append(rex)
        self.buf.append(0xC7)
        self.buf.append((mod << 6) | (b & 7))
        self.buf += disp_bytes + struct.pack("<I", imm & 0xFFFFFFFF)

    def mov_rm8_imm8(self, base: str, disp: int, imm: int) -> None:
        b = REG64[base]
        mod, disp_bytes = self._modrm_disp(b, disp)
        rex = _rex(False, 0, 0, b)
        if rex != 0x40:
            self.buf.append(rex)
        self.buf.append(0xC6)
        self.buf.append((mod << 6) | (b & 7))
        self.buf += disp_bytes + bytes([imm & 0xFF])

    def mov_r64_from_mem(self, dst: str, base: str, disp: int = 0) -> None:
        d, b = REG64[dst], REG64[base]
        mod, sib, disp_bytes = self._modrm_mem(b, disp)
        rex = _rex(True, d, 0, b)
        self.buf.append(rex)
        self.buf.append(0x8B)
        self.buf.append((mod << 6) | ((d & 7) << 3) | (b & 7))
        self.buf += sib + disp_bytes

    def mov_mem8_from_r64_low(self, base: str, disp: int, src: str) -> None:
        s, b = REG64[src], REG64[base]
        mod, sib, disp_bytes = self._modrm_mem(b, disp)
        rex = _rex(False, s, 0, b)
        if rex != 0x40:
            self.buf.append(rex)
        self.buf.append(0x88)
        self.buf.append((mod << 6) | ((s & 7) << 3) | (b & 7))
        self.buf += sib + disp_bytes

    def add_r64_imm8(self, reg: str, imm8: int) -> None:
        r = REG64[reg]
        self.buf.append(_rex(True, 0, 0, r))
        self.buf.append(0x83)
        self.buf.append(0xC0 | (r & 7))
        self.buf.append(imm8 & 0xFF)

    def lea_mem(self, dst: str, base: str, disp: int = 0) -> None:
        d, b = REG64[dst], REG64[base]
        mod, sib, disp_bytes = self._modrm_mem(b, disp)
        self.buf.append(_rex(True, d, 0, b))
        self.buf.append(0x8D)
        self.buf.append((mod << 6) | ((d & 7) << 3) | (b & 7))
        self.buf += sib + disp_bytes

    def movzx_r32_from_mem8(self, dst32: str, base: str, disp: int = 0) -> None:
        d, b = REG32[dst32], REG64[base]
        mod, sib, disp_bytes = self._modrm_mem(b, disp)
        rex = _rex(False, d, 0, b)
        if rex != 0x40:
            self.buf.append(rex)
        self.buf += bytes([0x0F, 0xB6])
        self.buf.append((mod << 6) | ((d & 7) << 3) | (b & 7))
        self.buf += sib + disp_bytes

    def test_r32_self(self, reg32: str) -> None:
        r = REG32[reg32]
        rex = _rex(False, r, 0, r)
        if rex != 0x40:
            self.buf.append(rex)
        self.buf += bytes([0x85, 0xC0 | ((r & 7) << 3) | (r & 7)])

    def lea_rip(self, reg: str, data_offset: int = 0) -> None:
        r = REG64[reg]
        self.buf += bytes([_rex(True, r, 0, 0), 0x8D, ((r & 7) << 3) | 5])
        disp_off = len(self.buf)
        self.buf += b"\x00\x00\x00\x00"
        self.lea_fixups.append((disp_off, len(self.buf), data_offset))

    def syscall(self) -> None:
        self.buf += b"\x0f\x05"

    def jcc(self, cc: str, label: str) -> None:
        opcodes = {"jc": 0x72, "jnc": 0x73, "je": 0x74, "jz": 0x74, "jne": 0x75, "jmp": 0xEB}
        if cc not in opcodes:
            raise ValueError(f"unsupported condition code: {cc}")
        self.buf += bytes([opcodes[cc], 0])
        self.jcc_fixups.append((len(self.buf) - 1, label))

    def jmp(self, label: str) -> None:
        self.jcc("jmp", label)

    def finish(self, data: bytes = b"") -> tuple[bytes, bytes]:
        for pos, label in self.jcc_fixups:
            if label not in self.labels:
                raise ValueError(f"undefined label {label}")
            rel = self.labels[label] - (pos + 1)
            if not -128 <= rel <= 127:
                raise ValueError(f"jcc to {label} out of rel8 range: {rel}")
            struct.pack_into("<b", self.buf, pos, rel)
        data_off = len(self.buf)
        for disp_off, next_ip, extra in self.lea_fixups:
            rel = data_off + extra - next_ip
            struct.pack_into("<i", self.buf, disp_off, rel)
        return bytes(self.buf), data


def build_hello_python() -> tuple[bytes, bytes]:
    cb = CodeBuilder()
    cb.mov_r64_imm32("rax", BSD_WRITE)
    cb.mov_r64_imm32("rdi", 1)
    cb.lea_rip("rsi")
    cb.mov_r64_imm32("rdx", len(HELLO_BYTES))
    cb.syscall()
    cb.mov_r64_imm32("rax", BSD_EXIT)
    cb.xor_r32_self("edi")
    cb.syscall()
    return cb.finish(HELLO_BYTES)


def build_process_start_python() -> tuple[bytes, bytes]:
    # Reads Darwin process-start ABI values: [rsp] = argc, [rsp+8] = argv[0].
    # Outputs "argc=<digit>\nargv0=<argv0 string>\n" via BSD write, then exit(0).
    cb = CodeBuilder()
    cb.mov_r64_from_mem("rax", "rsp", 0)       # argc
    cb.add_r64_imm8("rax", 0x30)               # ASCII digit for argc 0..9
    cb.mov_mem8_from_r64_low("rsp", -8, "rax") # store digit in red zone
    # write(1, "argc=", 5)
    cb.mov_r64_imm32("rax", BSD_WRITE)
    cb.mov_r64_imm32("rdi", 1)
    cb.lea_rip("rsi", 0)
    cb.mov_r64_imm32("rdx", 5)
    cb.syscall()
    # write(1, &argc_digit, 1)
    cb.mov_r64_imm32("rax", BSD_WRITE)
    cb.mov_r64_imm32("rdi", 1)
    cb.lea_mem("rsi", "rsp", -8)
    cb.mov_r64_imm32("rdx", 1)
    cb.syscall()
    # write(1, "\nargv0=", 7)
    cb.mov_r64_imm32("rax", BSD_WRITE)
    cb.mov_r64_imm32("rdi", 1)
    cb.lea_rip("rsi", 5)
    cb.mov_r64_imm32("rdx", 7)
    cb.syscall()
    # strlen(argv[0])
    cb.mov_r64_from_mem("r12", "rsp", 8)
    cb.xor_r32_self("r13d")
    cb.label("strlen_loop")
    cb.movzx_r32_from_mem8("eax", "r12", 0)
    cb.test_r32_self("eax")
    cb.jcc("je", "strlen_done")
    cb.add_r64_imm8("r12", 1)
    cb.add_r64_imm8("r13", 1)
    cb.jmp("strlen_loop")
    cb.label("strlen_done")
    # write(1, argv[0], len)
    cb.mov_r64_imm32("rax", BSD_WRITE)
    cb.mov_r64_imm32("rdi", 1)
    cb.mov_r64_from_mem("rsi", "rsp", 8)
    cb.mov_r64_r64("rdx", "r13")
    cb.syscall()
    # write(1, "\n", 1)
    cb.mov_r64_imm32("rax", BSD_WRITE)
    cb.mov_r64_imm32("rdi", 1)
    cb.lea_rip("rsi", 12)
    cb.mov_r64_imm32("rdx", 1)
    cb.syscall()
    # exit(0)
    cb.mov_r64_imm32("rax", BSD_EXIT)
    cb.xor_r32_self("edi")
    cb.syscall()
    return cb.finish(PROCESS_START_CONST)


def build_errno_ret_python() -> tuple[bytes, bytes]:
    # write(-1, "Hello, Cider\n", 13): a correct Darwin BSD adapter sets CF=1
    # and returns EBADF (9) in rax. Exit with rax. If CF is clear (buggy adapter),
    # exit with marker 125 (and stdout would also be polluted).
    cb = CodeBuilder()
    cb.mov_r64_imm32("rax", BSD_WRITE)
    cb.mov_r64_imm32("rdi", 0xFFFFFFFF)  # -1 (sign-extended imm32)
    cb.lea_rip("rsi")
    cb.mov_r64_imm32("rdx", len(HELLO_BYTES))
    cb.syscall()
    cb.jcc("jnc", "unexpected_success")
    cb.mov_r64_r64("rdi", "rax")  # exit(errno)
    cb.mov_r64_imm32("rax", BSD_EXIT)
    cb.syscall()
    cb.label("unexpected_success")
    cb.mov_r64_imm32("rdi", 125)
    cb.mov_r64_imm32("rax", BSD_EXIT)
    cb.syscall()
    return cb.finish(HELLO_BYTES)


def build_unknown_syscall_python() -> tuple[bytes, bytes]:
    # Invoke an unassigned BSD-class syscall (0x02_000fff); a Darwin adapter
    # sets CF=1 and returns ENOSYS (78). Exit with rax; CF clear => exit 125.
    unknown_call = 0x2000FFF
    cb = CodeBuilder()
    cb.mov_r64_imm32("rax", unknown_call)
    cb.syscall()
    cb.jcc("jnc", "unexpected_success")
    cb.mov_r64_r64("rdi", "rax")
    cb.mov_r64_imm32("rax", BSD_EXIT)
    cb.syscall()
    cb.label("unexpected_success")
    cb.mov_r64_imm32("rdi", 125)
    cb.mov_r64_imm32("rax", BSD_EXIT)
    cb.syscall()
    return cb.finish(b"")


def build_six_regs_python() -> tuple[bytes, bytes]:
    # Exercise all six Darwin x86_64 syscall argument registers:
    #   mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0)
    #   rdi=0, rsi=4096, rdx=3, r10=0x1002, r8=-1, r9=0, rax=0x20000c5
    # On success write "6regs ok\n" from the mapped page to stdout and exit 0.
    # On CF error exit with (rax & 0xff) (e.g. errno 78 if mmap is unimplemented).
    cb = CodeBuilder()
    cb.xor_r32_self("edi")             # addr = 0
    cb.mov_r64_imm32("rsi", PAGE_SIZE)  # length = 4096
    cb.mov_r64_imm32("rdx", 3)          # PROT_READ | PROT_WRITE
    cb.mov_r64_imm32("r10", 0x1002)     # MAP_PRIVATE | MAP_ANON (Darwin)
    cb.mov_r64_imm32("r8", 0xFFFFFFFF)  # fd = -1
    cb.xor_r32_self("r9d")              # offset = 0
    cb.mov_r64_imm32("rax", BSD_MMAP)
    cb.syscall()
    cb.jcc("jc", "mmap_failed")
    # Store "6regs ok\n" (9 bytes) into the returned mapping.
    cb.mov_rm32_imm32("rax", 0, int.from_bytes(b"6reg", "little"))
    cb.mov_rm32_imm32("rax", 4, int.from_bytes(b"s ok", "little"))
    cb.mov_rm8_imm8("rax", 8, ord("\n"))
    # write(1, mapped_ptr, 9)
    cb.mov_r64_r64("rsi", "rax")
    cb.mov_r64_imm32("rdi", 1)
    cb.mov_r64_imm32("rdx", len(SIX_REGS_BYTES))
    cb.mov_r64_imm32("rax", BSD_WRITE)
    cb.syscall()
    # exit(0)
    cb.mov_r64_imm32("rax", BSD_EXIT)
    cb.xor_r32_self("edi")
    cb.syscall()
    cb.label("mmap_failed")
    cb.movzx_r32_from_r8_low("edi", "eax")  # edi = rax & 0xff
    cb.mov_r64_imm32("rax", BSD_EXIT)
    cb.syscall()
    return cb.finish(b"")


# ---------------------------------------------------------------------------
# Host GNU as -> ELF64 object extraction for hello.S
# ---------------------------------------------------------------------------

def extract_sections_from_elf(
    obj: bytes,
    *,
    const_symbol: str,
    expected_const: bytes,
    source_name: str,
) -> tuple[bytes, bytes]:
    if len(obj) < 64 or obj[:4] != b"\x7fELF":
        raise ValueError("not an ELF object")
    if obj[4] != 2 or obj[5] != 1:
        raise ValueError("expected ELF64 little-endian object")
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)
    if e_shentsize < 64 or e_shnum == 0 or e_shoff + e_shnum * e_shentsize > len(obj):
        raise ValueError("invalid ELF section header table")
    secs: list[dict[str, Any]] = []
    for idx in range(e_shnum):
        off = e_shoff + idx * e_shentsize
        (name_off, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
         sh_link, sh_info, sh_align, sh_entsize) = struct.unpack_from("<IIQQQQIIQQ", obj, off)
        secs.append({
            "index": idx,
            "name_off": name_off,
            "type": sh_type,
            "flags": sh_flags,
            "addr": sh_addr,
            "offset": sh_offset,
            "size": sh_size,
            "link": sh_link,
            "info": sh_info,
            "align": sh_align,
            "entsize": sh_entsize,
        })
    if e_shstrndx >= len(secs):
        raise ValueError("invalid ELF shstrndx")
    shstr = secs[e_shstrndx]
    shstr_bytes = obj[shstr["offset"]: shstr["offset"] + shstr["size"]]

    def sec_name(sec: dict[str, Any]) -> str:
        start = sec["name_off"]
        end = shstr_bytes.find(b"\x00", start)
        if end < 0:
            end = len(shstr_bytes)
        return shstr_bytes[start:end].decode("ascii", errors="replace")

    for sec in secs:
        sec["name"] = sec_name(sec)

    for sec in secs:
        if sec["name"] in (".rela.text", ".rel.text") and sec["size"] != 0:
            raise ValueError(f"{source_name} produced relocations ({sec['name']}); expected none")
    text_sec = next((s for s in secs if s["name"] == ".text"), None)
    if text_sec is None:
        raise ValueError(f"ELF object has no .text section ({source_name})")
    text = obj[text_sec["offset"]: text_sec["offset"] + text_sec["size"]]

    const_off: int | None = None
    symtab = next((s for s in secs if s["type"] == 2), None)  # SHT_SYMTAB
    if symtab is not None and symtab["link"] < len(secs):
        strtab_sec = secs[symtab["link"]]
        strtab = obj[strtab_sec["offset"]: strtab_sec["offset"] + strtab_sec["size"]]
        entsize = symtab["entsize"] or 24
        for off in range(symtab["offset"], symtab["offset"] + symtab["size"], entsize):
            if off + 24 > len(obj):
                break
            st_name, _st_info, _st_other, st_shndx, st_value, _st_size = struct.unpack_from(
                "<IBBHQQ", obj, off
            )
            end = strtab.find(b"\x00", st_name)
            if end < 0:
                end = len(strtab)
            name = strtab[st_name:end].decode("ascii", errors="replace")
            if name == const_symbol and st_shndx == text_sec["index"]:
                const_off = st_value
                break
    if const_off is None:
        found = text.find(expected_const)
        if found < 0:
            raise ValueError(
                f"could not locate {const_symbol} symbol or string in assembled {source_name}"
            )
        const_off = found
    code = text[:const_off]
    const = text[const_off:]
    if not code:
        raise ValueError(f"empty code before {const_symbol} in assembled {source_name}")
    if const != expected_const:
        raise ValueError(f"unexpected assembled {const_symbol} bytes: {const!r}")
    return code, const


def extract_hello_sections_from_elf(obj: bytes) -> tuple[bytes, bytes]:
    return extract_sections_from_elf(
        obj,
        const_symbol="msg",
        expected_const=HELLO_BYTES,
        source_name="hello.S",
    )


def assemble_with_as(
    as_path: str,
    source_path: Path,
    *,
    const_symbol: str,
    expected_const: bytes,
    source_name: str,
    tmp_prefix: str,
) -> tuple[bytes, bytes]:
    if not source_path.exists():
        raise FileNotFoundError(f"missing assembly source: {source_path}")
    with tempfile.TemporaryDirectory(prefix=tmp_prefix) as tmpdir:
        obj_path = Path(tmpdir) / (source_path.stem + ".o")
        proc = subprocess.run(
            [as_path, "--64", "-o", str(obj_path), str(source_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if proc.returncode != 0:
            stderr = proc.stderr.decode("utf-8", errors="replace")
            raise RuntimeError(f"GNU as failed (exit {proc.returncode}): {stderr.strip()}")
        return extract_sections_from_elf(
            obj_path.read_bytes(),
            const_symbol=const_symbol,
            expected_const=expected_const,
            source_name=source_name,
        )


def assemble_hello_with_as(as_path: str, hello_s: Path) -> tuple[bytes, bytes]:
    return assemble_with_as(
        as_path,
        hello_s,
        const_symbol="msg",
        expected_const=HELLO_BYTES,
        source_name="hello.S",
        tmp_prefix="cider_a7_",
    )


def assemble_process_start_with_as(as_path: str, source: Path) -> tuple[bytes, bytes]:
    return assemble_with_as(
        as_path,
        source,
        const_symbol="process_start_const",
        expected_const=PROCESS_START_CONST,
        source_name="process_start.S",
        tmp_prefix="cider_a7_ps_",
    )


def load_process_start_code(backend: str) -> tuple[bytes, bytes, str]:
    if backend == "python":
        code, const = build_process_start_python()
        return code, const, "python"
    if backend in ("auto", "as"):
        as_path = shutil.which("as")
        if as_path:
            try:
                code, const = assemble_process_start_with_as(as_path, PROCESS_START_PATH)
                return code, const, "as"
            except Exception as exc:
                if backend == "as":
                    raise
                print(
                    f"warning: host as failed for process_start.S ({exc}); "
                    "falling back to pure-Python encoder",
                    file=sys.stderr,
                )
        elif backend == "as":
            raise RuntimeError("GNU as not found in PATH")
        code, const = build_process_start_python()
        return code, const, "python"
    raise ValueError(f"unknown backend: {backend}")


def load_hello_code(backend: str) -> tuple[bytes, bytes, str]:
    if backend == "python":
        code, const = build_hello_python()
        return code, const, "python"
    if backend in ("auto", "as"):
        as_path = shutil.which("as")
        if as_path:
            try:
                code, const = assemble_hello_with_as(as_path, HELLO_PATH)
                return code, const, "as"
            except Exception as exc:
                if backend == "as":
                    raise
                print(
                    f"warning: host as failed ({exc}); falling back to pure-Python encoder",
                    file=sys.stderr,
                )
        elif backend == "as":
            raise RuntimeError("GNU as not found in PATH")
        code, const = build_hello_python()
        return code, const, "python"
    raise ValueError(f"unknown backend: {backend}")


# ---------------------------------------------------------------------------
# Structural validator and self-check
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class ValidationResult:
    status: str
    detail: str
    meta: dict[str, Any] = dataclasses.field(default_factory=dict)


def validate_macho(data: bytes, expected_cputype: int = CPU_TYPE_X86_64) -> ValidationResult:
    """Validate a static x86_64 Mach-O 64 executable against Phase 1A rules.

    Returns status names aligned with cider::api::ImageStatus where applicable:
    ok, truncated, unsupported_arch, unsupported_interpreter, bounds_violation,
    segment_overlap, misaligned_segment, no_entry, non_executable_entry,
    invalid_zero_fill, too_many_segments, invalid_argument.
    """
    if len(data) < 32:
        return ValidationResult("truncated", f"file length {len(data)} < mach_header_64 (32)")
    (magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds,
     flags, reserved) = struct.unpack_from("<8I", data, 0)
    meta: dict[str, Any] = {
        "magic": magic,
        "cputype": cputype,
        "cpusubtype": cpusubtype,
        "filetype": filetype,
        "ncmds": ncmds,
        "sizeofcmds": sizeofcmds,
        "flags": flags,
        "reserved": reserved,
        "commands": [],
        "segments": [],
        "sections": [],
        "entry_rip": None,
        "entry_section": None,
        "thread_flavor": None,
        "thread_count": None,
        "rsp": None,
        "rflags": None,
        "cs": None,
    }
    if magic != MH_MAGIC_64:
        return ValidationResult(
            "invalid_argument",
            f"bad magic 0x{magic:08x} (expected MH_MAGIC_64 0x{MH_MAGIC_64:08x})",
            meta,
        )
    if cputype != expected_cputype:
        return ValidationResult(
            "unsupported_arch",
            f"cputype 0x{cputype:08x} != expected 0x{expected_cputype:08x}",
            meta,
        )
    if filetype != MH_EXECUTE:
        return ValidationResult("invalid_argument", f"filetype {filetype} != MH_EXECUTE (2)", meta)
    if 32 + sizeofcmds > len(data):
        return ValidationResult(
            "truncated",
            f"header+sizeofcmds ({32 + sizeofcmds}) > file length ({len(data)})",
            meta,
        )

    off = 32
    cmd_end = 32 + sizeofcmds
    segments: list[dict[str, Any]] = []
    threads: list[dict[str, Any]] = []
    dynamic_cmd: int | None = None
    allowed_static = {LC_SEGMENT_64, LC_UNIXTHREAD}

    for idx in range(ncmds):
        if off + 8 > cmd_end or off + 8 > len(data):
            return ValidationResult("truncated", f"load command #{idx} header out of bounds", meta)
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmdsize < 8 or off + cmdsize > cmd_end or off + cmdsize > len(data):
            return ValidationResult(
                "truncated",
                f"load command #{idx} (0x{cmd:x}) size {cmdsize} out of bounds",
                meta,
            )
        meta["commands"].append({"cmd": cmd, "cmdsize": cmdsize, "offset": off})

        if cmd in UNSUPPORTED_DYNAMIC_COMMANDS:
            dynamic_cmd = cmd
        elif cmd not in allowed_static:
            return ValidationResult(
                "invalid_argument", f"unknown or unsupported load command 0x{cmd:x}", meta
            )

        if cmd == LC_SEGMENT_64:
            if cmdsize < 72:
                return ValidationResult("truncated", "LC_SEGMENT_64 cmdsize < 72", meta)
            (_scmd, _scmdsize, segname_raw, vmaddr, vmsize, fileoff, filesize,
             maxprot, initprot, nsects, sflags) = struct.unpack_from(
                "<II16sQQQQiiII", data, off
            )
            segname = segname_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
            if cmdsize < 72 + 80 * nsects:
                return ValidationResult(
                    "truncated",
                    f"segment {segname} cmdsize {cmdsize} < 72 + 80*{nsects}",
                    meta,
                )
            seg: dict[str, Any] = {
                "segname": segname,
                "vmaddr": vmaddr,
                "vmsize": vmsize,
                "fileoff": fileoff,
                "filesize": filesize,
                "maxprot": maxprot,
                "initprot": initprot,
                "nsects": nsects,
                "flags": sflags,
                "sections": [],
            }
            for s_idx in range(nsects):
                s_off = off + 72 + 80 * s_idx
                (sectname_raw, s_segname_raw, addr, size, offset, align, reloff,
                 nreloc, sec_flags, _r1, _r2, _r3) = struct.unpack_from(
                    "<16s16sQQIIIIIIII", data, s_off
                )
                sec = {
                    "sectname": sectname_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace"),
                    "segname": s_segname_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace"),
                    "addr": addr,
                    "size": size,
                    "offset": offset,
                    "align": align,
                    "reloff": reloff,
                    "nreloc": nreloc,
                    "flags": sec_flags,
                }
                seg["sections"].append(sec)
                meta["sections"].append(sec)
            segments.append(seg)
            meta["segments"].append(seg)

        elif cmd == LC_UNIXTHREAD:
            if cmdsize < 16:
                return ValidationResult("truncated", "LC_UNIXTHREAD cmdsize < 16", meta)
            flavor, count = struct.unpack_from("<II", data, off + 8)
            state_len = count * 4
            if 16 + state_len > cmdsize:
                return ValidationResult("truncated", "LC_UNIXTHREAD state truncated", meta)
            state = data[off + 16: off + 16 + state_len]
            threads.append({"flavor": flavor, "count": count, "state": state})
            meta["thread_flavor"] = flavor
            meta["thread_count"] = count

        off += cmdsize

    if off != cmd_end:
        return ValidationResult(
            "truncated", f"load commands ended at {off}, header says {cmd_end}", meta
        )
    if dynamic_cmd is not None:
        return ValidationResult(
            "unsupported_interpreter",
            f"dynamic load command 0x{dynamic_cmd:x} is not supported in Phase 1A static images",
            meta,
        )
    if len(segments) > 64:
        return ValidationResult("too_many_segments", f"segment count {len(segments)} > 64", meta)

    # Segment alignment, bounds, and overlap (half-open virtual ranges).
    for seg in segments:
        name = seg["segname"]
        if seg["vmaddr"] % PAGE_SIZE != 0 or seg["vmsize"] % PAGE_SIZE != 0:
            return ValidationResult(
                "misaligned_segment",
                f"segment {name} not 4 KiB aligned: vmaddr=0x{seg['vmaddr']:x} "
                f"vmsize=0x{seg['vmsize']:x}",
                meta,
            )
        if seg["fileoff"] % PAGE_SIZE != 0:
            return ValidationResult(
                "misaligned_segment",
                f"segment {name} fileoff 0x{seg['fileoff']:x} not 4 KiB aligned",
                meta,
            )
        if seg["filesize"] > seg["vmsize"]:
            return ValidationResult(
                "invalid_zero_fill",
                f"segment {name} filesize 0x{seg['filesize']:x} > vmsize 0x{seg['vmsize']:x}",
                meta,
            )
        if seg["fileoff"] + seg["filesize"] > len(data):
            return ValidationResult(
                "bounds_violation",
                f"segment {name} file range [0x{seg['fileoff']:x}, "
                f"0x{seg['fileoff'] + seg['filesize']:x}) exceeds file length {len(data)}",
                meta,
            )
        if seg["vmaddr"] + seg["vmsize"] > (1 << 64):
            return ValidationResult(
                "bounds_violation", f"segment {name} virtual range overflows 64-bit space", meta
            )
    for i in range(len(segments)):
        for j in range(i + 1, len(segments)):
            a, b = segments[i], segments[j]
            if a["vmsize"] == 0 or b["vmsize"] == 0:
                continue
            if a["vmaddr"] < b["vmaddr"] + b["vmsize"] and b["vmaddr"] < a["vmaddr"] + a["vmsize"]:
                return ValidationResult(
                    "segment_overlap",
                    f"segments {a['segname']} and {b['segname']} overlap",
                    meta,
                )

    # Section bounds and alignment.
    for seg in segments:
        for sec in seg["sections"]:
            if sec["segname"] and sec["segname"] != seg["segname"]:
                return ValidationResult(
                    "invalid_argument",
                    f"section {sec['sectname']} segname {sec['segname']} != {seg['segname']}",
                    meta,
                )
            if sec["addr"] < seg["vmaddr"] or sec["addr"] + sec["size"] > seg["vmaddr"] + seg["vmsize"]:
                return ValidationResult(
                    "bounds_violation",
                    f"section {sec['sectname']} vm range outside segment {seg['segname']}",
                    meta,
                )
            if (
                sec["offset"] + sec["size"] > seg["fileoff"] + seg["filesize"]
                or sec["offset"] + sec["size"] > len(data)
            ):
                return ValidationResult(
                    "bounds_violation",
                    f"section {sec['sectname']} file range exceeds segment/file bounds",
                    meta,
                )
            if sec["align"] <= 32:
                alignment = 1 << sec["align"]
                if sec["addr"] % alignment != 0 or sec["offset"] % alignment != 0:
                    return ValidationResult(
                        "misaligned_segment",
                        f"section {sec['sectname']} not aligned to 2^{sec['align']}",
                        meta,
                    )

    # Entry point comes from LC_UNIXTHREAD x86_THREAD_STATE64.
    x86_thread = next((t for t in threads if t["flavor"] == 4 and t["count"] == 42), None)
    if x86_thread is None:
        return ValidationResult(
            "no_entry", "no x86_THREAD_STATE64 (flavor 4, count 42) LC_UNIXTHREAD", meta
        )
    regs = struct.unpack("<21Q", x86_thread["state"])
    rip = regs[16]
    meta["entry_rip"] = rip
    meta["rsp"] = regs[7]
    meta["rflags"] = regs[17]
    meta["cs"] = regs[18]

    entry_seg = None
    for seg in segments:
        if seg["vmaddr"] <= rip < seg["vmaddr"] + seg["vmsize"]:
            entry_seg = seg
            break
    if entry_seg is None:
        return ValidationResult(
            "non_executable_entry", f"entry rip 0x{rip:x} is not inside any segment", meta
        )
    if entry_seg["segname"] != "__TEXT" or (entry_seg["initprot"] & VM_PROT_EXECUTE) == 0:
        return ValidationResult(
            "non_executable_entry",
            f"entry rip 0x{rip:x} in segment {entry_seg['segname']} "
            f"initprot={entry_seg['initprot']} is not executable __TEXT",
            meta,
        )
    entry_sec = None
    for sec in entry_seg["sections"]:
        if sec["addr"] <= rip < sec["addr"] + sec["size"]:
            entry_sec = sec
            break
    if entry_sec is None or (
        entry_sec["flags"] & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)
    ) == 0:
        return ValidationResult(
            "non_executable_entry",
            f"entry rip 0x{rip:x} is not inside an instruction-bearing section of __TEXT",
            meta,
        )
    meta["entry_section"] = entry_sec["sectname"]
    return ValidationResult("ok", "valid static x86_64 Mach-O 64", meta)


@dataclasses.dataclass(frozen=True)
class FixtureSpec:
    filename: str
    expected_status: str
    description: str
    expected_syscalls: tuple[int, ...] = ()
    expected_const: bytes | None = None
    check_lea_to_const: bool = False


FIXTURE_SPECS = [
    FixtureSpec(
        "hello_cider.macho",
        "ok",
        'write(1, "Hello, Cider\\n", 13); exit(0)',
        expected_syscalls=(BSD_WRITE, BSD_EXIT),
        expected_const=HELLO_BYTES,
        check_lea_to_const=True,
    ),
    FixtureSpec(
        "errno_ret.macho",
        "ok",
        "write(-1, ...) -> CF=1, exit(errno=EBADF 9); CF clear -> exit(125)",
        expected_syscalls=(BSD_WRITE, BSD_EXIT),
        expected_const=HELLO_BYTES,
        check_lea_to_const=True,
    ),
    FixtureSpec(
        "unknown_syscall.macho",
        "ok",
        "unknown BSD call 0x2000fff -> CF=1, exit(errno=ENOSYS 78); CF clear -> exit(125)",
        expected_syscalls=(0x2000FFF, BSD_EXIT),
    ),
    FixtureSpec(
        "six_regs.macho",
        "ok",
        "6-register mmap(0,4096,3,0x1002,-1,0), write from mapping, exit(0); CF error exits errno&0xff",
        expected_syscalls=(BSD_MMAP, BSD_WRITE, BSD_EXIT),
    ),
    FixtureSpec(
        "process_start.macho",
        "ok",
        'process-start ABI: reads [rsp]=argc and [rsp+8]=argv[0], writes "argc=<digit>\\nargv0=<argv0>\\n", exit(0)',
        expected_syscalls=(BSD_WRITE, BSD_EXIT),
        expected_const=PROCESS_START_CONST,
    ),
    FixtureSpec(
        "truncated.macho",
        "truncated",
        "hello_cider.macho truncated to 64 bytes",
    ),
    FixtureSpec(
        "arm64.macho",
        "unsupported_arch",
        "valid arm64 Mach-O (CPU_TYPE_ARM64, ARM_THREAD_STATE64)",
    ),
    FixtureSpec(
        "dylinker.macho",
        "unsupported_interpreter",
        "x86_64 Mach-O carrying LC_LOAD_DYLINKER (/usr/lib/dyld)",
    ),
    FixtureSpec(
        "non_exec_entry.macho",
        "non_executable_entry",
        "x86_64 Mach-O whose __TEXT segment lacks VM_PROT_EXECUTE",
    ),
    FixtureSpec(
        "bounds_violation.macho",
        "bounds_violation",
        "x86_64 Mach-O whose __TEXT filesize exceeds actual file length",
    ),
]


def build_all_fixtures(backend: str) -> tuple[dict[str, bytes], str]:
    hello_code, hello_const, backend_used = load_hello_code(backend)

    errno_code, errno_const = build_errno_ret_python()
    unknown_code, unknown_const = build_unknown_syscall_python()
    six_code, six_const = build_six_regs_python()
    process_code, process_const, _ = load_process_start_code(backend)

    arm64_code = struct.pack(
        "<3I",
        0xD2800020,  # mov x16, #1 (Darwin BSD exit)
        0xD2800000,  # mov x0, #0
        0xD4000001,  # svc #0
    )

    built: dict[str, bytes] = {}
    built["hello_cider.macho"] = build_macho(hello_code, hello_const)
    built["errno_ret.macho"] = build_macho(errno_code, errno_const)
    built["unknown_syscall.macho"] = build_macho(unknown_code, unknown_const)
    built["six_regs.macho"] = build_macho(six_code, six_const)
    built["process_start.macho"] = build_macho(process_code, process_const)
    built["dylinker.macho"] = build_macho(
        hello_code, hello_const, MachOOptions(extra_commands=[make_dylinker_command()])
    )
    built["non_exec_entry.macho"] = build_macho(
        hello_code,
        hello_const,
        MachOOptions(text_initprot=VM_PROT_READ, text_maxprot=VM_PROT_READ),
    )
    built["bounds_violation.macho"] = build_macho(
        hello_code, hello_const, MachOOptions(text_filesize_override=PAGE_SIZE)
    )
    built["truncated.macho"] = built["hello_cider.macho"][:64]
    built["arm64.macho"] = build_macho(
        arm64_code,
        b"",
        MachOOptions(
            cputype=CPU_TYPE_ARM64,
            cpusubtype=CPU_SUBTYPE_ARM64_ALL,
            arch_kind="arm64",
        ),
    )
    return built, backend_used


def self_check_fixture(spec: FixtureSpec, data: bytes) -> tuple[list[str], ValidationResult]:
    errors: list[str] = []
    res = validate_macho(data)
    if res.status != spec.expected_status:
        errors.append(
            f"status {res.status!r} ({res.detail}) != expected {spec.expected_status!r}"
        )
        return errors, res
    if spec.expected_status != "ok":
        return errors, res

    meta = res.meta
    seg_by_name = {seg["segname"]: seg for seg in meta["segments"]}

    # __PAGEZERO check.
    pz = seg_by_name.get("__PAGEZERO")
    if pz is None:
        errors.append("missing __PAGEZERO segment")
    else:
        if (
            pz["vmaddr"] != 0
            or pz["vmsize"] != PAGEZERO_SIZE
            or pz["filesize"] != 0
            or pz["initprot"] != 0
            or pz["maxprot"] != 0
        ):
            errors.append(f"bad __PAGEZERO layout: {pz}")

    # __TEXT check.
    text_seg = seg_by_name.get("__TEXT")
    if text_seg is None:
        errors.append("missing __TEXT segment")
        return errors, res
    if text_seg["vmaddr"] != TEXT_BASE:
        errors.append(f"__TEXT vmaddr 0x{text_seg['vmaddr']:x} != 0x{TEXT_BASE:x}")
    if text_seg["vmsize"] != PAGE_SIZE:
        errors.append(f"__TEXT vmsize 0x{text_seg['vmsize']:x} != 0x{PAGE_SIZE:x}")
    if text_seg["fileoff"] != 0:
        errors.append(f"__TEXT fileoff 0x{text_seg['fileoff']:x} != 0")
    if text_seg["vmsize"] % PAGE_SIZE != 0 or text_seg["fileoff"] % PAGE_SIZE != 0:
        errors.append("__TEXT not 4 KiB page aligned")
    if (text_seg["initprot"] & (VM_PROT_READ | VM_PROT_EXECUTE)) != (
        VM_PROT_READ | VM_PROT_EXECUTE
    ):
        errors.append(f"__TEXT initprot={text_seg['initprot']} is not R|X")
    if text_seg["filesize"] > text_seg["vmsize"]:
        errors.append("__TEXT filesize > vmsize")
    if text_seg["fileoff"] + text_seg["filesize"] > len(data):
        errors.append("__TEXT file range exceeds file length")

    # Command set must be static only.
    cmd_ids = {c["cmd"] for c in meta["commands"]}
    if not cmd_ids <= {LC_SEGMENT_64, LC_UNIXTHREAD}:
        errors.append(f"unexpected load commands present: {[hex(c) for c in cmd_ids]}")

    # Entry rip must be inside executable __TEXT and point at __text start.
    entry_rip = meta["entry_rip"]
    if entry_rip is None or not (TEXT_BASE <= entry_rip < TEXT_BASE + PAGE_SIZE):
        errors.append(f"entry rip 0x{entry_rip or 0:x} not inside __TEXT")
    if meta["entry_section"] != "__text":
        errors.append(f"entry section {meta['entry_section']!r} != '__text'")

    sections = text_seg["sections"]
    text_secs = [s for s in sections if s["sectname"] == "__text"]
    const_secs = [s for s in sections if s["sectname"] == "__const"]
    if not text_secs:
        errors.append("missing __text section")
        return errors, res
    text_sec = text_secs[0]
    if entry_rip != text_sec["addr"]:
        errors.append(f"entry rip 0x{entry_rip or 0:x} != __text.addr 0x{text_sec['addr']:x}")
    code_bytes = data[text_sec["offset"]: text_sec["offset"] + text_sec["size"]]

    # Code sanity: expected mov rax, imm32 encodings and syscall opcodes.
    for num in spec.expected_syscalls:
        pattern = b"\x48\xc7\xc0" + struct.pack("<I", num & 0xFFFFFFFF)
        if pattern not in code_bytes:
            errors.append(f"missing encoding of mov rax, 0x{num:x} in __text")
    syscall_count = code_bytes.count(b"\x0f\x05")
    if syscall_count < len(spec.expected_syscalls):
        errors.append(
            f"only {syscall_count} syscall opcodes in __text, expected >= {len(spec.expected_syscalls)}"
        )

    # Const sanity and optional RIP-relative lea target check.
    if spec.expected_const is not None:
        if not const_secs:
            errors.append("missing __const section")
        else:
            const_sec = const_secs[0]
            actual_const = data[const_sec["offset"]: const_sec["offset"] + const_sec["size"]]
            if actual_const != spec.expected_const:
                errors.append(f"__const bytes {actual_const!r} != {spec.expected_const!r}")
            if spec.check_lea_to_const:
                # Find `lea rsi, [rip + disp32]` = 48 8d 35 <disp32>.
                lea_pat = b"\x48\x8d\x35"
                pos = code_bytes.find(lea_pat)
                if pos < 0 or pos + 7 > len(code_bytes):
                    errors.append("missing lea rsi,[rip+disp32] in __text")
                else:
                    disp = struct.unpack_from("<i", code_bytes, pos + 3)[0]
                    target = text_sec["addr"] + pos + 7 + disp
                    if target != const_sec["addr"]:
                        errors.append(
                            f"lea target 0x{target:x} != __const.addr 0x{const_sec['addr']:x}"
                        )
    elif const_secs:
        errors.append("unexpected __const section")

    return errors, res


def format_summary(spec: FixtureSpec, data: bytes, res: ValidationResult) -> str:
    if res.status == "ok":
        meta = res.meta
        seg_text = ", ".join(
            f"{seg['segname']}[vm=0x{seg['vmaddr']:x}+0x{seg['vmsize']:x},"
            f"file=0x{seg['fileoff']:x}+0x{seg['filesize']:x},"
            f"prot={seg['initprot']}/{seg['maxprot']}]"
            for seg in meta["segments"]
        )
        return (
            f"[ok] {spec.filename}: {len(data)} bytes; entry=0x{meta['entry_rip']:x} "
            f"(__TEXT,{meta['entry_section']}); {seg_text}"
        )
    return f"[ok] {spec.filename}: rejected as expected ({spec.expected_status}: {res.detail})"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate and self-check Cider Phase 1A A7 static Mach-O fixtures."
    )
    parser.add_argument(
        "--out-dir",
        default=str(DEFAULT_OUT_DIR),
        help=f"Output directory for generated .macho files (default: {DEFAULT_OUT_DIR})",
    )
    parser.add_argument(
        "--backend",
        choices=("auto", "as", "python"),
        default="auto",
        help="Assembler backend for hello.S: auto (prefer GNU as), as, or python",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Only validate files already present in --out-dir; do not regenerate",
    )
    args = parser.parse_args(argv)
    out_dir = Path(args.out_dir)

    if args.check_only:
        if not out_dir.is_dir():
            print(f"error: output directory does not exist: {out_dir}", file=sys.stderr)
            return 1
        backend_used = "check-only"
        disk_data: dict[str, bytes] = {}
        for spec in FIXTURE_SPECS:
            path = out_dir / spec.filename
            if not path.is_file():
                print(f"[fail] {spec.filename}: missing file {path}", file=sys.stderr)
                return 1
            disk_data[spec.filename] = path.read_bytes()
    else:
        built, backend_used = build_all_fixtures(args.backend)
        out_dir.mkdir(parents=True, exist_ok=True)
        for spec in FIXTURE_SPECS:
            path = out_dir / spec.filename
            path.write_bytes(built[spec.filename])
        disk_data = {spec.filename: (out_dir / spec.filename).read_bytes() for spec in FIXTURE_SPECS}
        for spec in FIXTURE_SPECS:
            if disk_data[spec.filename] != built[spec.filename]:
                print(f"[fail] {spec.filename}: disk contents differ from generated bytes", file=sys.stderr)
                return 1

    failed = 0
    for spec in FIXTURE_SPECS:
        data = disk_data[spec.filename]
        errors, res = self_check_fixture(spec, data)
        if errors:
            failed += 1
            print(f"[fail] {spec.filename}:", file=sys.stderr)
            for err in errors:
                print(f"       - {err}", file=sys.stderr)
        else:
            print(format_summary(spec, data, res))

    if failed:
        print(f"self-check FAILED: {failed}/{len(FIXTURE_SPECS)} fixtures invalid", file=sys.stderr)
        return 1
    mode = "check-only" if args.check_only else f"backend={backend_used}"
    print(
        f"self-check passed: {len(FIXTURE_SPECS)}/{len(FIXTURE_SPECS)} fixtures "
        f"valid in {out_dir} ({mode})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
