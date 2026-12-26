#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""UnRosetta2 dynamic mach-o loader integration suite.

Builds synthetic guest roots in a temporary directory: a small LC_MAIN
executable, a zero-linked synthetic /usr/lib/dyld that validates the initial
stack, commpage and optional prepared shared cache before jumping to the
executable's entry, and (optionally) a prepared dyld_shared_cache_arm64e with
a subcache and a v4 dynamic region.  Both Unicorn and Dynarmic runners use the
same suite:

    python3 -B dynamic.py --runner <path/to/unrosetta2>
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
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import guest  # noqa: E402

# Reuse the A7 Mach-O header builder's ARM64 thread-state encoder.
CPU_TYPE_ARM64 = guest.CPU_TYPE_ARM64
CPU_TYPE_X86_64 = 0x01000007
CPU_SUBTYPE_ARM64_ALL = guest.CPU_SUBTYPE_ARM64_ALL
CPU_SUBTYPE_ARM64E = guest.CPU_SUBTYPE_ARM64E
CPU_SUBTYPE_ARM64E_CAPS = 0x80000002  # high 8 bits are capability bits
CPU_SUBTYPE_X86_64_ALL = 3
GUEST_PAGE_SIZE = guest.GUEST_PAGE_SIZE

MH_MAGIC_64 = 0xFEEDFACF
MH_EXECUTE = 2
MH_DYLINKER = 7
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
LC_SEGMENT_64 = 0x19
LC_UNIXTHREAD = 0x05
LC_LOAD_DYLINKER = 0x0E
LC_ID_DYLINKER = 0x0F
LC_MAIN = 0x80000028
VM_PROT_READ = 1
VM_PROT_RW = 3
VM_PROT_RX = 5

MAIN_BASE = 0x100000000
DYLD_BASE = 0x104000000
STACK_TOP = 0x170000000
STACK_SIZE = 8 * 1024 * 1024
COMMPAGE_RO_BASE = 0xFFFFF4000
COMMPAGE_RW_BASE = 0xFFFFFC000
COMMPAGE_SIGNATURE = int.from_bytes(b"commpage", "little")

CODE_OFF = 0x1000
SYS_SHARED_REGION_CHECK_NP = 294
DARWIN_ENOMEM = 12
COND_EQ = guest.COND_EQ
COND_NE = guest.COND_NE
COND_CS = guest.COND_CS
COND_CC = guest.COND_CC
COND_HI = 8

# Prepared shared-cache constants (WSM prepared slide-zero arm64e layout).
CACHE_MAGIC = b"dyld_v1  arm64e\x00"
CACHE_DIR = "/System/Library/dyld"
CRYPTEX_DIR = "/System/Cryptexes/OS/System/Library/dyld"
CACHE_NAME = "dyld_shared_cache_arm64e"
CACHE_BASE = 0x180000000
CACHE_MAP_SIZE = 0x10000
CACHE_SHARED_REGION = 0x40000
CACHE_DYNAMIC_OFFSET = 0x30000
CACHE_PAGE = 0x4000
CACHE_MAIN_UUID = bytes(range(0x10, 0x20))
CACHE_SUB_UUID = bytes(range(0x20, 0x30))
V4_MAGIC = b"dyld_data    v4\x00"
assert len(V4_MAGIC) == 16
V4_WORD0 = int.from_bytes(V4_MAGIC[0:8], "little")
V4_WORD1 = int.from_bytes(V4_MAGIC[8:16], "little")

FAIL_DYLD = 90
FAIL_APP = 80


def _align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def _pad16(name: str) -> bytes:
    return name.encode("ascii").ljust(16, b"\x00")


def _format_uuid(raw: bytes) -> str:
    text = raw.hex().upper()
    return f"{text[0:8]}-{text[8:12]}-{text[12:16]}-{text[16:20]}-{text[20:32]}"


# ---------------------------------------------------------------------------
# ARM64 helpers beyond guest.Arm64's published subset.
# ---------------------------------------------------------------------------


def _sub_imm(a: guest.Arm64, rd: int, rn: int, imm: int) -> None:
    if not 0 <= imm <= 0xFFF:
        raise ValueError(f"invalid SUB immediate: {imm}")
    a.emit(0xD1000000 | (imm << 10) | ((rn & 31) << 5) | (rd & 31))


def _br(a: guest.Arm64, rn: int) -> None:
    a.emit(0xD61F0000 | ((rn & 31) << 5))


# ---------------------------------------------------------------------------
# Mach-O construction.
# ---------------------------------------------------------------------------


def _lc_segment(
    name: str,
    vmaddr: int,
    vmsize: int,
    fileoff: int,
    filesize: int,
    maxprot: int = VM_PROT_RX,
    initprot: int = VM_PROT_RX,
) -> bytes:
    return struct.pack(
        "<II16sQQQQiiII",
        LC_SEGMENT_64,
        72,
        _pad16(name),
        vmaddr,
        vmsize,
        fileoff,
        filesize,
        maxprot,
        initprot,
        0,
        0,
    )


def _lc_dylinker(cmd: int, path: str = "/usr/lib/dyld") -> bytes:
    raw = path.encode("ascii") + b"\x00"
    cmdsize = _align_up(12 + len(raw), 8)
    return struct.pack("<III", cmd, cmdsize, 12) + raw + b"\x00" * (cmdsize - 12 - len(raw))


def _lc_main(entryoff: int) -> bytes:
    return struct.pack("<IIQQ", LC_MAIN, 24, entryoff & 0xFFFFFFFFFFFFFFFF, 0)


def _lc_unixthread(pc: int) -> bytes:
    state = guest.macho.arm64_thread_state(pc & 0xFFFFFFFFFFFFFFFF)
    return struct.pack("<IIII", LC_UNIXTHREAD, 16 + len(state), 6, 68) + state


def build_macho_image(
    code: bytes,
    commands: list[bytes],
    *,
    filetype: int,
    base: int,
    subtype: int,
    cputype: int = CPU_TYPE_ARM64,
    maxprot: int = VM_PROT_RX,
    initprot: int = VM_PROT_RX,
    vmsize_extra: int = 0,
) -> bytes:
    total_len = _align_up(CODE_OFF + len(code), GUEST_PAGE_SIZE)
    vmsize = total_len + vmsize_extra
    segment = _lc_segment("__TEXT", base, vmsize, 0, total_len, maxprot, initprot)
    cmds = segment + b"".join(commands)
    if len(cmds) % 8 != 0 or len(cmds) > CODE_OFF - 32:
        raise AssertionError("Mach-O load commands do not fit before code")
    header = struct.pack(
        "<IIIIIIII",
        MH_MAGIC_64,
        cputype,
        subtype & 0xFFFFFFFF,
        filetype,
        1 + len(commands),
        len(cmds),
        1,  # MH_NOUNDEFS
        0,
    )
    image = bytearray(header + cmds)
    image += b"\x00" * (CODE_OFF - len(image))
    image += code
    image += b"\x00" * (total_len - len(image))
    if len(image) != total_len:
        raise AssertionError("Mach-O image padding mismatch")
    return bytes(image)


def build_fat(slices: list[tuple[int, int, bytes]], *, fat64: bool = False) -> bytes:
    align_shift = 14
    entry_size = 32 if fat64 else 20
    header_size = 8 + len(slices) * entry_size
    cursor = _align_up(header_size, 1 << align_shift)
    placements: list[tuple[int, int, int, int, bytes]] = []
    for cputype, subtype, body in slices:
        placements.append((cputype, subtype, cursor, len(body), body))
        cursor = _align_up(cursor + len(body), 1 << align_shift)
    out = bytearray(cursor)
    struct.pack_into(">II", out, 0, FAT_MAGIC_64 if fat64 else FAT_MAGIC, len(slices))
    for index, (cputype, subtype, offset, size, body) in enumerate(placements):
        pos = 8 + index * entry_size
        if fat64:
            struct.pack_into(">IIQQII", out, pos, cputype, subtype, offset, size, align_shift, 0)
        else:
            struct.pack_into(">IIIII", out, pos, cputype, subtype, offset, size, align_shift)
        out[offset : offset + size] = body
    return bytes(out)


# ---------------------------------------------------------------------------
# Guest code.
# ---------------------------------------------------------------------------


def app_code(marker: bytes, argc: int) -> bytes:
    a = guest.Arm64()
    # Verify the dyld handoff: x0=argc, x1=argv, x2=envp, x3=apple.
    a.movz(9, argc & 0xFFFF)
    a.cmp_reg(0, 9)
    a.b_cond(COND_NE, "fail")
    a.movz(9, 0)
    a.cmp_reg(1, 9)
    a.b_cond(COND_EQ, "fail")
    a.ldr64(10, 1, 0)
    a.cmp_reg(10, 9)
    a.b_cond(COND_EQ, "fail")
    a.cmp_reg(2, 9)
    a.b_cond(COND_EQ, "fail")
    a.ldr64(11, 2, 0)
    a.cmp_reg(11, 9)
    a.b_cond(COND_NE, "fail")
    a.cmp_reg(3, 9)
    a.b_cond(COND_EQ, "fail")
    a.ldr64(12, 3, 0)
    a.cmp_reg(12, 9)
    a.b_cond(COND_EQ, "fail")
    guest.emit_write_imm(a, 1, "marker", len(marker))
    a.b_cond(COND_CS, "fail")
    a.cmp_imm(0, len(marker))
    a.b_cond(COND_NE, "fail")
    guest.emit_exit(a, 0)
    a.label("fail")
    guest.emit_exit(a, FAIL_APP)
    a.label("marker")
    a.raw(marker)
    return a.assemble()


def build_main_macho(
    marker: bytes,
    argc: int,
    *,
    base: int = MAIN_BASE,
    subtype: int = CPU_SUBTYPE_ARM64E,
    entryoff: int = CODE_OFF,
    maxprot: int = VM_PROT_RX,
    initprot: int = VM_PROT_RX,
    load_dylinker: bool = True,
    lc_main: bool = True,
    extra_commands: tuple[bytes, ...] = (),
    cputype: int = CPU_TYPE_ARM64,
) -> bytes:
    code = app_code(marker, argc) if cputype == CPU_TYPE_ARM64 else b"\x00" * 4
    commands: list[bytes] = []
    if load_dylinker:
        commands.append(_lc_dylinker(LC_LOAD_DYLINKER))
    if lc_main:
        commands.append(_lc_main(entryoff))
    commands.extend(extra_commands)
    return build_macho_image(
        code,
        commands,
        filetype=MH_EXECUTE,
        base=base,
        subtype=subtype,
        cputype=cputype,
        maxprot=maxprot,
        initprot=initprot,
    )


def _exit_only(status: int) -> bytes:
    a = guest.Arm64()
    guest.emit_exit(a, status)
    return a.assemble()


@dataclasses.dataclass(frozen=True)
class CacheExpect:
    base: int
    uuid: str
    subcache_addr: int | None = None
    v4_addr: int | None = None
    v4_path: str | None = None


def build_dyld_code(
    argv: tuple[str, ...],
    *,
    main_base: int = MAIN_BASE,
    main_entry: int | None = None,
    cache: CacheExpect | None = None,
) -> bytes:
    """Synthetic dyld: checks the WSM stack, commpage, cache syscall then
    dispatches to LC_MAIN with x0=argc, x1=argv, x2=envp, x3=apple."""
    if main_entry is None:
        main_entry = main_base + CODE_OFF
    a = guest.Arm64()
    data: list[tuple[str, bytes]] = []
    counter = [0]

    def fresh(prefix: str) -> str:
        counter[0] += 1
        return f"{prefix}_{counter[0]}"

    def add_data(raw: bytes) -> str:
        name = fresh("data")
        data.append((name, raw))
        return name

    def compare_cstr(ptr_reg: int, expected: bytes, match: str, mismatch: str,
                     *, include_nul: bool = True) -> None:
        raw = expected + (b"\x00" if include_nul else b"")
        label = add_data(raw)
        loop = fresh("cmp_loop")
        a.add_imm(9, ptr_reg, 0)
        a.adr(10, label)
        a.movz(11, 0)
        a.label(loop)
        a.ldrb(12, 9)
        a.ldrb(13, 10)
        a.cmp_reg(12, 13)
        a.b_cond(COND_NE, mismatch)
        a.add_imm(9, 9, 1)
        a.add_imm(10, 10, 1)
        a.add_imm(11, 11, 1)
        a.cmp_imm(11, len(raw))
        a.b_cond(COND_NE, loop)
        a.b(match)

    def check_cstr(ptr_reg: int, expected: bytes, mismatch: str) -> None:
        ok = fresh("cmp_ok")
        compare_cstr(ptr_reg, expected, ok, mismatch, include_nul=True)
        a.label(ok)

    fail = "fail"

    # Initial SP is inside the guarded 8 MiB stack.
    a.add_imm(18, 31, 0)
    a.mov_const(19, STACK_TOP)
    a.cmp_reg(18, 19)
    a.b_cond(COND_HI, fail)
    a.mov_const(19, STACK_TOP - STACK_SIZE)
    a.cmp_reg(18, 19)
    a.b_cond(COND_CC, fail)

    # [SP+0] = main executable header VA.
    a.ldr64(19, 31, 0)
    a.mov_const(20, main_base)
    a.cmp_reg(19, 20)
    a.b_cond(COND_NE, fail)

    # [SP+8] = argc; [SP+16...] = argv[0..argc-1], NULL.
    argc = len(argv)
    a.ldr64(19, 31, 8)
    a.mov_const(20, argc)
    a.cmp_reg(19, 20)
    a.b_cond(COND_NE, fail)
    for index, item in enumerate(argv):
        offset = 16 + 8 * index
        a.ldr64(19, 31, offset)
        a.movz(9, 0)
        a.cmp_reg(19, 9)
        a.b_cond(COND_EQ, fail)
        check_cstr(19, item.encode("utf-8"), fail)
    a.ldr64(19, 31, 16 + 8 * argc)
    a.movz(9, 0)
    a.cmp_reg(19, 9)
    a.b_cond(COND_NE, fail)

    # Empty envp terminator; skip any envp entries to find apple[] start.
    env_start_off = 16 + 8 * (argc + 1)
    a.add_imm(26, 31, env_start_off)
    a.add_imm(14, 26, 0)
    env_loop = fresh("env_loop")
    env_done = fresh("env_done")
    a.label(env_loop)
    a.ldr64(19, 14, 0)
    a.movz(9, 0)
    a.cmp_reg(19, 9)
    a.b_cond(COND_EQ, env_done)
    a.add_imm(14, 14, 8)
    a.b(env_loop)
    a.label(env_done)
    a.add_imm(14, 14, 8)
    a.add_imm(25, 14, 0)  # apple[] start

    # Locate apple keys by value; ordering and extra keys do not matter.
    a.movz(22, 0)  # executable_path found
    a.movz(23, 0)  # arm64e_abi found
    a.movz(24, 0)  # dyld_shared_cache_uuid found
    apple_loop = fresh("apple_loop")
    apple_next = fresh("apple_next")
    apple_done = fresh("apple_done")
    a.label(apple_loop)
    a.ldr64(21, 14, 0)
    a.movz(9, 0)
    a.cmp_reg(21, 9)
    a.b_cond(COND_EQ, apple_done)
    exec_match = fresh("exec_match")
    exec_no = fresh("exec_no")
    compare_cstr(21, b"executable_path=/bin/app", exec_match, exec_no)
    a.label(exec_match)
    a.movz(22, 1)
    a.b(apple_next)
    a.label(exec_no)
    abi_match = fresh("abi_match")
    abi_no = fresh("abi_no")
    compare_cstr(21, b"arm64e_abi=os", abi_match, abi_no)
    a.label(abi_match)
    a.movz(23, 1)
    a.b(apple_next)
    a.label(abi_no)
    if cache is not None:
        uuid_match = fresh("uuid_match")
        uuid_no = fresh("uuid_no")
        expected_uuid = f"dyld_shared_cache_uuid={cache.uuid}".encode("utf-8")
        compare_cstr(21, expected_uuid, uuid_match, uuid_no)
        a.label(uuid_match)
        a.movz(24, 1)
        a.b(apple_next)
        a.label(uuid_no)
    else:
        uuid_no = fresh("uuid_no")
        compare_cstr(
            21,
            b"dyld_shared_cache_uuid=",
            fail,
            uuid_no,
            include_nul=False,
        )
        a.label(uuid_no)
    a.label(apple_next)
    a.add_imm(14, 14, 8)
    a.b(apple_loop)
    a.label(apple_done)
    a.cmp_imm(22, 0)
    a.b_cond(COND_EQ, fail)
    a.cmp_imm(23, 0)
    a.b_cond(COND_EQ, fail)
    if cache is not None:
        a.cmp_imm(24, 0)
        a.b_cond(COND_EQ, fail)

    # Both commpage mappings match the v3 image: signature, version, page shifts.
    for base in (COMMPAGE_RO_BASE, COMMPAGE_RW_BASE):
        a.mov_const(19, base)
        a.ldr64(20, 19, 0)
        a.mov_const(21, COMMPAGE_SIGNATURE)
        a.cmp_reg(20, 21)
        a.b_cond(COND_NE, fail)
        a.ldrb(20, 19, 0x1E)
        a.cmp_imm(20, 3)
        a.b_cond(COND_NE, fail)
        a.ldrb(20, 19, 0x1F)
        a.cmp_imm(20, 0)
        a.b_cond(COND_NE, fail)
        for offset in (0x24, 0x25, 0x37):
            a.ldrb(20, 19, offset)
            a.cmp_imm(20, 14)
            a.b_cond(COND_NE, fail)

    # shared_region_check_np(294) with arg0 pointing at a stack scratch slot.
    _sub_imm(a, 18, 31, 16)
    a.movz(16, SYS_SHARED_REGION_CHECK_NP)
    a.add_imm(0, 18, 0)
    a.svc()
    if cache is not None:
        a.b_cond(COND_CS, fail)
        a.movz(9, 0)
        a.cmp_reg(0, 9)
        a.b_cond(COND_NE, fail)
        a.ldr64(19, 18, 0)
        a.mov_const(20, cache.base)
        a.cmp_reg(19, 20)
        a.b_cond(COND_NE, fail)
        # The first mapping is the main cache file and starts with its magic.
        a.mov_const(19, cache.base)
        a.ldr64(20, 19, 0)
        a.mov_const(21, int.from_bytes(b"dyld_v1 ", "little"))
        a.cmp_reg(20, 21)
        a.b_cond(COND_NE, fail)
        if cache.subcache_addr is not None:
            a.mov_const(19, cache.subcache_addr)
            a.ldr64(20, 19, 0)
            a.mov_const(21, int.from_bytes(b"dyld_v1 ", "little"))
            a.cmp_reg(20, 21)
            a.b_cond(COND_NE, fail)
        if cache.v4_addr is not None and cache.v4_path is not None:
            path_bytes = cache.v4_path.encode("utf-8")
            len_with_nul = len(path_bytes) + 1
            off1 = 0x70
            off2 = off1 + len_with_nul
            if off2 > 0xFFF:
                raise ValueError("v4 guest path too long")
            a.mov_const(19, cache.v4_addr)
            a.ldr64(20, 19, 0)
            a.mov_const(21, V4_WORD0)
            a.cmp_reg(20, 21)
            a.b_cond(COND_NE, fail)
            a.ldr64(20, 19, 8)
            a.mov_const(21, V4_WORD1)
            a.cmp_reg(20, 21)
            a.b_cond(COND_NE, fail)
            q20 = off1 | (off2 << 32)
            a.ldr64(20, 19, 0x20)
            a.mov_const(21, q20)
            a.cmp_reg(20, 21)
            a.b_cond(COND_NE, fail)
            q58 = len_with_nul | (len_with_nul << 32)
            a.ldr64(20, 19, 0x58)
            a.mov_const(21, q58)
            a.cmp_reg(20, 21)
            a.b_cond(COND_NE, fail)
            for offset in (off1, off2):
                a.add_imm(20, 19, offset)
                check_cstr(20, path_bytes, fail)
    else:
        a.b_cond(COND_CC, fail)
        a.cmp_imm(0, DARWIN_ENOMEM)
        a.b_cond(COND_NE, fail)

    # Jump to LC_MAIN: x0=argc, x1=argv, x2=envp, x3=apple.
    a.ldr64(0, 31, 8)
    a.add_imm(1, 31, 16)
    a.add_imm(2, 26, 0)
    a.add_imm(3, 25, 0)
    a.mov_const(16, main_entry)
    _br(a, 16)

    a.label(fail)
    guest.emit_exit(a, FAIL_DYLD)
    for name, raw in data:
        a.label(name)
        a.raw(raw)
    return a.assemble()


def build_dyld_macho(
    argv: tuple[str, ...],
    *,
    main_base: int = MAIN_BASE,
    main_entry: int | None = None,
    subtype: int = CPU_SUBTYPE_ARM64E,
    macho_base: int = 0,
    entry_off: int = CODE_OFF,
    cache: CacheExpect | None = None,
    filetype: int = MH_DYLINKER,
    id_dylinker: bool = True,
    code: bytes | None = None,
) -> bytes:
    if code is None:
        code = build_dyld_code(
            argv, main_base=main_base, main_entry=main_entry, cache=cache
        )
    commands = [_lc_unixthread(macho_base + entry_off)]
    if id_dylinker:
        commands.append(_lc_dylinker(LC_ID_DYLINKER))
    return build_macho_image(
        code,
        commands,
        filetype=filetype,
        base=macho_base,
        subtype=subtype,
    )


# ---------------------------------------------------------------------------
# Synthetic prepared shared cache.
# ---------------------------------------------------------------------------


def make_cache_file(
    uuid: bytes,
    mapping_addr: int,
    mapping_size: int,
    *,
    shared_region_size: int = 0,
    dynamic_offset: int = 0,
    subcache_entries: tuple[tuple[bytes, int, str], ...] = (),
    slide: bool = True,
    magic: bytes = CACHE_MAGIC,
    maxprot: int = VM_PROT_RX,
    initprot: int = VM_PROT_RX,
) -> bytes:
    header_size = 0x400  # mappingOffset >= public dyld_cache_header size
    if mapping_size < 0x800:
        raise ValueError("cache mapping too small for header tables")
    buf = bytearray(mapping_size)
    buf[0:16] = magic.ljust(16, b"\x00")[:16]
    struct.pack_into("<II", buf, 0x10, header_size, 1)
    buf[0x58:0x68] = uuid
    struct.pack_into("<Q", buf, 0xE8, shared_region_size)
    slide_off = 0x480 if slide else 0
    struct.pack_into("<II", buf, 0x138, slide_off, 1 if slide else 0)
    subcache_off = 0x4C0 if subcache_entries else 0
    struct.pack_into("<II", buf, 0x188, subcache_off, len(subcache_entries))
    struct.pack_into("<Q", buf, 0x1F0, dynamic_offset)
    struct.pack_into("<Q", buf, 0x1F8, CACHE_PAGE if dynamic_offset else 0)
    struct.pack_into("<QQQII", buf, header_size, mapping_addr, mapping_size, 0, maxprot, initprot)
    if slide:
        struct.pack_into(
            "<QQQQQQII",
            buf,
            slide_off,
            mapping_addr,
            mapping_size,
            0,
            0,
            0,
            0,
            maxprot,
            initprot,
        )
    for index, (sub_uuid, vm_offset, suffix) in enumerate(subcache_entries):
        suffix_raw = suffix.encode("ascii")
        if not (2 <= len(suffix_raw) <= 32 and suffix_raw.startswith(b".") and b".." not in suffix_raw):
            raise ValueError(f"invalid subcache suffix: {suffix!r}")
        struct.pack_into(
            "<16sQ32s",
            buf,
            subcache_off + index * 56,
            sub_uuid,
            vm_offset,
            suffix_raw.ljust(32, b"\x00"),
        )
    return bytes(buf)


def build_cache_files(
    dir_path: str = CACHE_DIR,
    *,
    base: int = CACHE_BASE,
    main_uuid: bytes = CACHE_MAIN_UUID,
    sub_uuid: bytes = CACHE_SUB_UUID,
    with_subcache: bool = True,
    with_v4: bool = True,
    slide: bool = True,
    main_magic: bytes = CACHE_MAGIC,
    sub_uuid_in_header: bytes | None = None,
    include_subcache_file: bool = True,
    shared_region_size: int | None = None,
    dynamic_offset: int | None = None,
    mapping_size: int = CACHE_MAP_SIZE,
) -> dict[str, bytes]:
    main_path = f"{dir_path}/{CACHE_NAME}"
    files: dict[str, bytes] = {}
    if shared_region_size is None:
        if with_v4:
            shared_region_size = CACHE_SHARED_REGION
        elif with_subcache:
            shared_region_size = 2 * mapping_size
        else:
            shared_region_size = mapping_size
    if dynamic_offset is None:
        dynamic_offset = CACHE_DYNAMIC_OFFSET if with_v4 else 0
    subcache_entries: tuple[tuple[bytes, int, str], ...] = ()
    if with_subcache:
        subcache_entries = ((sub_uuid, mapping_size, ".01"),)
    files[main_path] = make_cache_file(
        main_uuid,
        base,
        mapping_size,
        shared_region_size=shared_region_size,
        dynamic_offset=dynamic_offset,
        subcache_entries=subcache_entries,
        slide=slide,
        magic=main_magic,
    )
    if with_subcache and include_subcache_file:
        header_uuid = sub_uuid_in_header if sub_uuid_in_header is not None else sub_uuid
        files[f"{main_path}.01"] = make_cache_file(
            header_uuid,
            base + mapping_size,
            mapping_size,
            slide=slide,
            magic=main_magic,
        )
    return files


# ---------------------------------------------------------------------------
# Test cases.
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Case:
    name: str
    description: str
    files: dict[str, bytes] = dataclasses.field(default_factory=dict)
    root_exists: bool = True
    guest_args: tuple[str, ...] = ()
    status: int = 0
    stdout: bytes = b""
    stderr_nonempty: bool = False
    cli_args: tuple[str, ...] | None = None


@dataclasses.dataclass(frozen=True)
class CaseResult:
    name: str
    ok: bool
    detail: str = ""


def _main_dyld_files(
    marker: bytes,
    args: tuple[str, ...],
    *,
    main_base: int = MAIN_BASE,
    main_subtype: int = CPU_SUBTYPE_ARM64E,
    dyld_subtype: int = CPU_SUBTYPE_ARM64E,
    cache: CacheExpect | None = None,
    cache_files: dict[str, bytes] | None = None,
    main_image: bytes | None = None,
    dyld_image: bytes | None = None,
) -> dict[str, bytes]:
    argv = ("/bin/app",) + args
    if main_image is None:
        main_image = build_main_macho(marker, len(argv), base=main_base, subtype=main_subtype)
    if dyld_image is None:
        dyld_image = build_dyld_macho(
            argv,
            main_base=main_base,
            main_entry=main_base + CODE_OFF,
            subtype=dyld_subtype,
            cache=cache,
        )
    files = {"/bin/app": main_image, "/usr/lib/dyld": dyld_image}
    if cache_files:
        files.update(cache_files)
    return files


def _success(
    name: str,
    description: str,
    marker: bytes,
    *,
    args: tuple[str, ...] = (),
    main_base: int = MAIN_BASE,
    main_subtype: int = CPU_SUBTYPE_ARM64E,
    dyld_subtype: int = CPU_SUBTYPE_ARM64E,
    cache: CacheExpect | None = None,
    cache_files: dict[str, bytes] | None = None,
    main_image: bytes | None = None,
    dyld_image: bytes | None = None,
) -> Case:
    files = _main_dyld_files(
        marker,
        args,
        main_base=main_base,
        main_subtype=main_subtype,
        dyld_subtype=dyld_subtype,
        cache=cache,
        cache_files=cache_files,
        main_image=main_image,
        dyld_image=dyld_image,
    )
    return Case(name, description, files=files, guest_args=args, stdout=marker)


def _failure(
    name: str,
    description: str,
    files: dict[str, bytes] | None = None,
    *,
    root_exists: bool = True,
    cli_args: tuple[str, ...] | None = None,
    status: int = 1,
) -> Case:
    return Case(
        name,
        description,
        files=files or {},
        root_exists=root_exists,
        status=status,
        stderr_nonempty=True,
        cli_args=cli_args,
    )


def _cache_expect(
    *,
    base: int = CACHE_BASE,
    with_v4: bool = True,
    with_subcache: bool = True,
    dir_path: str = CACHE_DIR,
    mapping_size: int = CACHE_MAP_SIZE,
    dynamic_offset: int = CACHE_DYNAMIC_OFFSET,
) -> CacheExpect:
    main_path = f"{dir_path}/{CACHE_NAME}"
    return CacheExpect(
        base=base,
        uuid=_format_uuid(CACHE_MAIN_UUID),
        subcache_addr=(base + mapping_size) if with_subcache else None,
        v4_addr=(base + dynamic_offset) if with_v4 else None,
        v4_path=main_path if with_v4 else None,
    )


def build_cases() -> list[Case]:
    cases: list[Case] = []
    args = ("alpha", "beta gamma")
    argv = ("/bin/app",) + args

    # Thin arm64e and generic ARM64.
    cases.append(
        _success(
            "thin_arm64e",
            "thin arm64e dyld parses stack, commpage and jumps to LC_MAIN",
            b"thin-arm64e\n",
            args=args,
            main_subtype=CPU_SUBTYPE_ARM64E,
            dyld_subtype=CPU_SUBTYPE_ARM64E,
        )
    )
    cases.append(
        _success(
            "thin_arm64",
            "thin generic ARM64 main and dyld are accepted",
            b"thin-arm64\n",
            args=("beta gamma",),
            main_subtype=CPU_SUBTYPE_ARM64_ALL,
            dyld_subtype=CPU_SUBTYPE_ARM64_ALL,
        )
    )

    # FAT/FAT64 preference and fallback.
    fat_args = ("fat",)
    fat_argv = ("/bin/app",) + fat_args
    fat_argc = len(fat_argv)
    generic = build_main_macho(b"fat-generic\n", fat_argc, subtype=CPU_SUBTYPE_ARM64_ALL)
    arm64e = build_main_macho(b"fat-arm64e\n", fat_argc, subtype=CPU_SUBTYPE_ARM64E_CAPS)
    fat = build_fat(
        [
            (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, generic),
            (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E_CAPS, arm64e),
        ]
    )
    cases.append(
        _success(
            "fat_prefers_arm64e",
            "FAT main prefers arm64e (capability bits masked) over earlier generic slice",
            b"fat-arm64e\n",
            args=fat_args,
            main_image=fat,
        )
    )

    fat64 = build_fat(
        [
            (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, generic),
            (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E_CAPS, arm64e),
        ],
        fat64=True,
    )
    cases.append(
        _success(
            "fat64_prefers_arm64e",
            "FAT64 main prefers arm64e with capability bits in the arch entry",
            b"fat-arm64e\n",
            args=fat_args,
            main_image=fat64,
        )
    )

    x86_slice = b"\x00" * 64
    fat_generic = build_fat(
        [
            (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, x86_slice),
            (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, generic),
        ]
    )
    cases.append(
        _success(
            "fat_generic_fallback",
            "FAT main skips x86_64 and falls back to generic ARM64",
            b"fat-generic\n",
            args=fat_args,
            main_image=fat_generic,
        )
    )

    # Universal dyld preference: bad generic slice first, good arm64e slice second.
    udyld_args = ("universal",)
    udyld_argv = ("/bin/app",) + udyld_args
    bad_dyld = build_dyld_macho(
        udyld_argv,
        subtype=CPU_SUBTYPE_ARM64_ALL,
        code=_exit_only(71),
    )
    good_dyld = build_dyld_macho(udyld_argv, subtype=CPU_SUBTYPE_ARM64E)
    dyld_fat = build_fat(
        [
            (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, bad_dyld),
            (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, good_dyld),
        ]
    )
    cases.append(
        _success(
            "universal_dyld_prefers_arm64e",
            "FAT dyld prefers the arm64e slice over an earlier generic slice",
            b"universal-app\n",
            args=udyld_args,
            dyld_image=dyld_fat,
        )
    )

    # No cache: shared_region_check_np fails with ENOMEM and apple has no UUID.
    ncache_args = ("no-cache", "two words")
    cases.append(
        _success(
            "no_cache",
            "absent cache: shared_region_check_np fails ENOMEM and no cache UUID apple",
            b"no-cache-app\n",
            args=ncache_args,
        )
    )

    # Prepared cache with subcache and v4 dynamic region.
    cache_args = ("cache", "two words")
    cache_files = build_cache_files(with_subcache=True, with_v4=True)
    cache_expect = _cache_expect(with_subcache=True, with_v4=True)
    cases.append(
        _success(
            "prepared_cache",
            "prepared cache maps main+subcache and exposes the v4 dynamic region",
            b"cache-arm64e\n",
            args=cache_args,
            cache=cache_expect,
            cache_files=cache_files,
        )
    )

    cryptex_files = build_cache_files(
        CRYPTEX_DIR, with_subcache=True, with_v4=True
    )
    cryptex_expect = _cache_expect(
        with_subcache=True, with_v4=True, dir_path=CRYPTEX_DIR
    )
    cases.append(
        _success(
            "cryptex_cache",
            "cache lookup falls back to the Cryptex path and reports its v4 path",
            b"cryptex-app\n",
            args=("cryptex",),
            cache=cryptex_expect,
            cache_files=cryptex_files,
        )
    )

    fallback_files = build_cache_files(
        with_subcache=False, with_v4=False, slide=False
    )
    fallback_expect = _cache_expect(with_subcache=False, with_v4=False)
    cases.append(
        _success(
            "cache_mapping_info_fallback",
            "prepared cache without slide table uses legacy mapping_info",
            b"mapping-info\n",
            args=("mapping",),
            cache=fallback_expect,
            cache_files=fallback_files,
        )
    )

    # Failure: absent root, missing app, missing dyld.
    cases.append(
        _failure(
            "absent_root",
            "nonexistent --root directory exits 1 with stderr",
            root_exists=False,
        )
    )
    valid_dyld = build_dyld_macho(("/bin/app",))
    cases.append(
        _failure(
            "missing_app",
            "root without /bin/app exits 1 with stderr",
            {"/usr/lib/dyld": valid_dyld},
        )
    )
    valid_main = build_main_macho(b"unused\n", 1)
    cases.append(
        _failure(
            "missing_dyld",
            "main with LC_LOAD_DYLINKER requires /usr/lib/dyld",
            {"/bin/app": valid_main},
        )
    )

    # Failure: invalid thin / FAT / slice selection.
    x86_main = build_main_macho(
        b"unused\n", 1, cputype=CPU_TYPE_X86_64, subtype=CPU_SUBTYPE_X86_64_ALL
    )
    cases.append(
        _failure(
            "invalid_thin_x86",
            "thin x86_64 main is rejected",
            {"/bin/app": x86_main, "/usr/lib/dyld": valid_dyld},
        )
    )
    no_arm64 = build_fat([(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, x86_slice)])
    cases.append(
        _failure(
            "invalid_fat_no_arm64",
            "FAT container without an ARM64 slice is rejected",
            {"/bin/app": no_arm64, "/usr/lib/dyld": valid_dyld},
        )
    )
    one_slice = build_fat(
        [(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, build_main_macho(b"unused\n", 1))]
    )
    bad_bounds = bytearray(one_slice)
    struct.pack_into(">I", bad_bounds, 8 + 12, len(one_slice) + 0x10000)
    cases.append(
        _failure(
            "invalid_fat_slice_bounds",
            "FAT slice extending past EOF is rejected",
            {"/bin/app": bytes(bad_bounds), "/usr/lib/dyld": valid_dyld},
        )
    )
    mismatched_slice = build_fat(
        [
            (
                CPU_TYPE_ARM64,
                CPU_SUBTYPE_ARM64E,
                build_main_macho(b"unused\n", 1, subtype=CPU_SUBTYPE_ARM64_ALL),
            )
        ]
    )
    cases.append(
        _failure(
            "invalid_fat_slice_mismatch",
            "FAT arm64e entry whose slice header is generic ARM64 is rejected",
            {"/bin/app": mismatched_slice, "/usr/lib/dyld": valid_dyld},
        )
    )

    # Failure: invalid main/dyld entries and load commands.
    cases.append(
        _failure(
            "invalid_main_entry_aligned",
            "LC_MAIN entryoff not 4-byte aligned is rejected",
            {
                "/bin/app": build_main_macho(b"unused\n", 1, entryoff=CODE_OFF + 2),
                "/usr/lib/dyld": valid_dyld,
            },
        )
    )
    cases.append(
        _failure(
            "invalid_main_entry_unmapped",
            "LC_MAIN entry outside mapped segments is rejected",
            {
                "/bin/app": build_main_macho(b"unused\n", 1, entryoff=0x20000),
                "/usr/lib/dyld": valid_dyld,
            },
        )
    )
    cases.append(
        _failure(
            "invalid_main_entry_nonexec",
            "LC_MAIN entry in a non-executable segment is rejected",
            {
                "/bin/app": build_main_macho(
                    b"unused\n",
                    1,
                    maxprot=VM_PROT_READ,
                    initprot=VM_PROT_READ,
                ),
                "/usr/lib/dyld": valid_dyld,
            },
        )
    )
    cases.append(
        _failure(
            "invalid_main_missing_dylinker",
            "dynamic main without LC_LOAD_DYLINKER /usr/lib/dyld is rejected",
            {
                "/bin/app": build_main_macho(b"unused\n", 1, load_dylinker=False),
                "/usr/lib/dyld": valid_dyld,
            },
        )
    )
    bad_dyld_entry = build_dyld_macho(("/bin/app",), entry_off=CODE_OFF + 2)
    cases.append(
        _failure(
            "invalid_dyld_entry",
            "dyld LC_UNIXTHREAD PC not 4-byte aligned is rejected",
            {"/bin/app": valid_main, "/usr/lib/dyld": bad_dyld_entry},
        )
    )
    wrong_type_dyld = build_dyld_macho(("/bin/app",), filetype=MH_EXECUTE)
    cases.append(
        _failure(
            "invalid_dyld_type",
            "MH_EXECUTE file at /usr/lib/dyld is rejected",
            {"/bin/app": valid_main, "/usr/lib/dyld": wrong_type_dyld},
        )
    )
    no_id_dyld = build_dyld_macho(("/bin/app",), id_dylinker=False)
    cases.append(
        _failure(
            "invalid_dyld_missing_id",
            "dyld without LC_ID_DYLINKER is rejected",
            {"/bin/app": valid_main, "/usr/lib/dyld": no_id_dyld},
        )
    )

    # Failure: overlaps between images, cache, stack and commpage.
    cases.append(
        _failure(
            "overlap_main_dyld",
            "main overlapping the relocated zero-linked dyld is rejected",
            _main_dyld_files(
                b"unused\n",
                (),
                main_base=DYLD_BASE,
                cache=None,
            ),
        )
    )
    cases.append(
        _failure(
            "overlap_stack",
            "main overlapping the guarded stack is rejected",
            _main_dyld_files(
                b"unused\n",
                (),
                main_base=STACK_TOP - GUEST_PAGE_SIZE,
            ),
        )
    )
    cases.append(
        _failure(
            "overlap_commpage",
            "main overlapping the RW commpage is rejected",
            _main_dyld_files(b"unused\n", (), main_base=COMMPAGE_RW_BASE),
        )
    )
    overlap_cache_files = build_cache_files(with_subcache=True, with_v4=False)
    overlap_cache_expect = _cache_expect(with_subcache=True, with_v4=False)
    cases.append(
        _failure(
            "overlap_cache_main",
            "main overlapping a prepared cache mapping is rejected",
            _main_dyld_files(
                b"unused\n",
                (),
                main_base=CACHE_BASE,
                cache=overlap_cache_expect,
                cache_files=overlap_cache_files,
            ),
        )
    )
    dyld_overlap_files = build_cache_files(
        base=DYLD_BASE, with_subcache=False, with_v4=False
    )
    dyld_overlap_expect = CacheExpect(
        base=DYLD_BASE, uuid=_format_uuid(CACHE_MAIN_UUID)
    )
    cases.append(
        _failure(
            "overlap_cache_dyld",
            "cache mapping overlapping dyld is rejected",
            _main_dyld_files(
                b"unused\n",
                (),
                cache=dyld_overlap_expect,
                cache_files=dyld_overlap_files,
            ),
        )
    )
    extra_data = _lc_segment("__DATA", MAIN_BASE, GUEST_PAGE_SIZE, 0, 0, VM_PROT_RW, VM_PROT_RW)
    cases.append(
        _failure(
            "invalid_main_segments_overlap",
            "overlapping segments within one main image are rejected",
            {
                "/bin/app": build_main_macho(
                    b"unused\n", 1, extra_commands=(extra_data,)
                ),
                "/usr/lib/dyld": valid_dyld,
            },
        )
    )

    # Failure: malformed cache, subcache mismatches and overbound v4 region.
    bad_magic_files = build_cache_files(
        with_subcache=False, with_v4=False, main_magic=b"notdyld!"
    )
    cases.append(
        _failure(
            "invalid_cache_magic",
            "prepared cache with a bad dyld_v1 magic is rejected",
            {
                "/bin/app": valid_main,
                "/usr/lib/dyld": valid_dyld,
                **bad_magic_files,
            },
        )
    )
    missing_sub_files = build_cache_files(
        with_subcache=True, with_v4=False, include_subcache_file=False
    )
    cases.append(
        _failure(
            "invalid_cache_missing_subcache",
            "declared subcache file missing is rejected",
            {
                "/bin/app": valid_main,
                "/usr/lib/dyld": valid_dyld,
                **missing_sub_files,
            },
        )
    )
    bad_uuid_files = build_cache_files(
        with_subcache=True,
        with_v4=False,
        sub_uuid_in_header=bytes(range(0x40, 0x50)),
    )
    cases.append(
        _failure(
            "invalid_cache_subcache_uuid",
            "subcache header UUID mismatch is rejected",
            {
                "/bin/app": valid_main,
                "/usr/lib/dyld": valid_dyld,
                **bad_uuid_files,
            },
        )
    )
    overbound_files = build_cache_files(
        with_subcache=False,
        with_v4=True,
        shared_region_size=CACHE_DYNAMIC_OFFSET,
    )
    cases.append(
        _failure(
            "invalid_cache_dynamic_bounds",
            "v4 dynamic region extending past sharedRegionSize is rejected",
            {
                "/bin/app": valid_main,
                "/usr/lib/dyld": valid_dyld,
                **overbound_files,
            },
        )
    )
    first_bad = build_cache_files(
        with_subcache=False, with_v4=False, main_magic=b"notdyld!"
    )
    second_good = build_cache_files(
        CRYPTEX_DIR, with_subcache=True, with_v4=True
    )
    fallback_dyld = build_dyld_macho(
        ("/bin/app",),
        cache=_cache_expect(
            with_subcache=True, with_v4=True, dir_path=CRYPTEX_DIR
        ),
    )
    cases.append(
        _failure(
            "invalid_cache_first_path",
            "invalid primary cache does not silently fall back to Cryptex cache",
            {
                "/bin/app": valid_main,
                "/usr/lib/dyld": fallback_dyld,
                **first_bad,
                **second_good,
            },
        )
    )

    cases.append(
        _failure(
            "usage_relative_path",
            "dynamic guest executable must be an absolute path (usage 2)",
            {},
            root_exists=False,
            cli_args=("--root", "{root}", "--", "relative/app"),
            status=2,
        )
    )
    return cases


# ---------------------------------------------------------------------------
# Harness.
# ---------------------------------------------------------------------------


def run_case(runner: Path, tmp: Path, case: Case, timeout: float) -> CaseResult:
    root = tmp / case.name
    if case.root_exists:
        root.mkdir(parents=True)
        for guest_path, data in case.files.items():
            host_path = root / guest_path.lstrip("/")
            host_path.parent.mkdir(parents=True, exist_ok=True)
            host_path.write_bytes(data)

    if case.cli_args is not None:
        command = [str(runner)] + [
            item.replace("{root}", str(root)) for item in case.cli_args
        ]
    else:
        command = [str(runner), "--root", str(root), "--", "/bin/app", *case.guest_args]

    try:
        proc = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return CaseResult(case.name, False, f"timed out after {timeout:g}s")
    except OSError as exc:
        return CaseResult(case.name, False, f"could not start runner: {exc}")

    problems: list[str] = []
    if proc.returncode != case.status:
        problems.append(f"exit {proc.returncode} (expected {case.status})")
    if proc.stdout != case.stdout:
        problems.append(f"stdout {proc.stdout!r} (expected {case.stdout!r})")
    if case.stderr_nonempty and not proc.stderr:
        problems.append("stderr was empty")

    if case.root_exists:
        for guest_path, original in case.files.items():
            host_path = root / guest_path.lstrip("/")
            try:
                current = host_path.read_bytes()
            except OSError as exc:
                problems.append(f"fixture {guest_path} disappeared: {exc}")
                continue
            if current != original:
                problems.append(f"fixture {guest_path} was modified")
    return CaseResult(case.name, not problems, "; ".join(problems))


def run_suite(runner: Path, timeout: float) -> int:
    if not runner.exists():
        print(f"dynamic.py: runner not found: {runner}", file=sys.stderr)
        return 1
    with tempfile.TemporaryDirectory(prefix="unrosetta2-dynamic-") as tmp:
        cases = build_cases()
        results = [
            run_case(runner, Path(tmp), case, timeout) for case in cases
        ]
    failed = 0
    for case, result in zip(cases, results):
        if result.ok:
            print(f"PASS {case.name}: {case.description}")
        else:
            failed += 1
            print(f"FAIL {case.name}: {case.description} -- {result.detail}")
    passed = len(results) - failed
    print(f"{passed}/{len(results)} cases passed")
    return 0 if failed == 0 else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="UnRosetta2 dynamic ARM64e fixture generator and harness"
    )
    parser.add_argument(
        "--runner", type=Path, required=True, help="path to the unrosetta2 runner"
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="per-case timeout in seconds (default: 10)",
    )
    args = parser.parse_args(argv)
    if not args.timeout > 0:
        parser.error("--timeout must be positive")
    return run_suite(args.runner, args.timeout)


if __name__ == "__main__":
    sys.exit(main())
