#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate D1 synthetic MH_DYLINKER / MH_EXECUTE fixtures.

Outputs (under --out-dir):
  dyld_thin.macho      synthetic MH_DYLINKER, linked at vmaddr 0, LC_UNIXTHREAD
                       x86_64 entry 0x400, LC_ID_DYLINKER "/usr/lib/dyld"
  dyld_bad_id.macho    same but LC_ID_DYLINKER "/usr/lib/other"
  main_bad.macho       dynamic MH_EXECUTE with LC_LOAD_DYLINKER "/usr/lib/dyld"
                       and LC_MAIN entry 0x400 (bad-entry marker, exit 77)
  main_bad_fat.macho   FAT universal (arm64 decoy + main_bad x86_64 slice)
"""

from __future__ import annotations

import argparse
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PAGE = 0x1000
TEXT_BASE = 0x100000000
PAGEZERO_SIZE = 0x100000000
CODE_OFF = 0x400
FILE_SIZE = 0x2000

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_X86_64_ALL = 3
CPU_SUBTYPE_ARM64_ALL = 0
MH_EXECUTE = 2
MH_DYLINKER = 7
MH_NOUNDEFS = 0x1

LC_SEGMENT_64 = 0x19
LC_UNIXTHREAD = 0x05
LC_LOAD_DYLIB = 0x0C
LC_LOAD_DYLINKER = 0x0E
LC_ID_DYLINKER = 0x0F
LC_MAIN = 0x80000028

VM_PROT_READ = 1
VM_PROT_WRITE = 2
VM_PROT_EXECUTE = 4
PROT_RX = VM_PROT_READ | VM_PROT_EXECUTE
PROT_RW = VM_PROT_READ | VM_PROT_WRITE
S_ATTR_PURE_INSTRUCTIONS = 0x80000000
S_ATTR_SOME_INSTRUCTIONS = 0x00000400


def align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def pad16(name: str) -> bytes:
    raw = name.encode("ascii")
    if len(raw) > 16:
        raise ValueError(f"Mach-O name too long: {name!r}")
    return raw.ljust(16, b"\x00")


def extract_text_section(obj: bytes) -> bytes:
    if len(obj) < 64 or obj[:4] != b"\x7fELF" or obj[4] != 2 or obj[5] != 1:
        raise ValueError("assembler output is not an ELF64 little-endian object")
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)
    if e_shentsize < 64 or e_shnum == 0:
        raise ValueError("invalid ELF section header table")

    def section_header(index: int) -> tuple[int, int, int, int]:
        off = e_shoff + index * e_shentsize
        name_off = struct.unpack_from("<I", obj, off)[0]
        sh_type = struct.unpack_from("<I", obj, off + 4)[0]
        sh_offset, sh_size = struct.unpack_from("<QQ", obj, off + 24)
        return name_off, sh_type, sh_offset, sh_size

    _, _, shstr_off, shstr_size = section_header(e_shstrndx)
    shstr = obj[shstr_off:shstr_off + shstr_size]
    for idx in range(e_shnum):
        name_off, sh_type, sh_offset, sh_size = section_header(idx)
        end = shstr.find(b"\x00", name_off)
        if end < 0:
            end = len(shstr)
        name = shstr[name_off:end].decode("ascii", errors="replace")
        if name in (".rela.text", ".rel.text") and sh_size != 0:
            raise ValueError("guest assembly emitted relocations; expected none")
        if name == ".text":
            if sh_type != 1 or sh_size == 0:
                raise ValueError("invalid .text section")
            return obj[sh_offset:sh_offset + sh_size]
    raise ValueError("ELF object has no .text section")


def assemble_guest(asm_path: Path) -> bytes:
    with tempfile.TemporaryDirectory(prefix="cider_d1_as_") as tmpdir:
        obj_path = Path(tmpdir) / "guest.o"
        proc = subprocess.run(
            ["as", "--64", "-o", str(obj_path), str(asm_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"as --64 failed (exit {proc.returncode}): {err}")
        return extract_text_section(obj_path.read_bytes())


def segment_64_cmd(
    name: str,
    vmaddr: int,
    vmsize: int,
    fileoff: int,
    filesize: int,
    maxprot: int,
    initprot: int,
    sections: list[tuple[str, str, int, int, int, int, int, int]] | None = None,
) -> bytes:
    sections = sections or []
    cmdsize = 72 + 80 * len(sections)
    out = bytearray(cmdsize)
    struct.pack_into(
        "<II16sQQQQiiII",
        out,
        0,
        LC_SEGMENT_64,
        cmdsize,
        pad16(name),
        vmaddr,
        vmsize,
        fileoff,
        filesize,
        maxprot,
        initprot,
        len(sections),
        0,
    )
    off = 72
    for sect_name, seg_name, addr, size, foff, align, _reloff, flags in sections:
        struct.pack_into(
            "<16s16sQQIIIIIIII",
            out,
            off,
            pad16(sect_name),
            pad16(seg_name),
            addr,
            size,
            foff,
            align,
            0,
            0,
            flags,
            0,
            0,
            0,
        )
        off += 80
    return bytes(out)


def lc_string_cmd(cmd: int, path: str, fixed_header: int) -> bytes:
    raw = path.encode("ascii") + b"\x00"
    cmdsize = align_up(fixed_header + len(raw), 8)
    out = bytearray(cmdsize)
    struct.pack_into("<III", out, 0, cmd, cmdsize, fixed_header)
    out[fixed_header:fixed_header + len(raw)] = raw
    return bytes(out)


def dylib_cmd(path: str) -> bytes:
    raw = path.encode("ascii") + b"\x00"
    cmdsize = align_up(24 + len(raw), 8)
    out = bytearray(cmdsize)
    struct.pack_into(
        "<IIIIII", out, 0, LC_LOAD_DYLIB, cmdsize, 24, 0, 0x00010000, 0x00010000
    )
    out[24:24 + len(raw)] = raw
    return bytes(out)


def unix_thread_cmd(rip: int) -> bytes:
    regs = [0] * 21
    regs[16] = rip
    state = struct.pack("<21Q", *regs)
    return struct.pack("<IIII", LC_UNIXTHREAD, 16 + len(state), 4, 42) + state


def main_cmd(entryoff: int, stacksize: int = 0x800000) -> bytes:
    return struct.pack("<IIQQ", LC_MAIN, 24, entryoff, stacksize)


def pack_macho(
    filetype: int, flags: int, commands: list[bytes], code: bytes
) -> bytes:
    cmds = b"".join(commands)
    if 32 + len(cmds) > CODE_OFF:
        raise ValueError("Mach-O header + load commands exceed CODE_OFF")
    if CODE_OFF + len(code) > PAGE:
        raise ValueError(f"code {len(code)} bytes does not fit __TEXT page")
    out = bytearray(FILE_SIZE)
    struct.pack_into(
        "<8I",
        out,
        0,
        MH_MAGIC_64,
        CPU_TYPE_X86_64,
        CPU_SUBTYPE_X86_64_ALL,
        filetype,
        len(commands),
        len(cmds),
        flags,
        0,
    )
    out[32:32 + len(cmds)] = cmds
    out[CODE_OFF:CODE_OFF + len(code)] = code
    return bytes(out)


def build_dyld(code: bytes, id_path: str) -> bytes:
    commands = [
        segment_64_cmd(
            "__TEXT",
            0,
            PAGE,
            0,
            PAGE,
            PROT_RX,
            PROT_RX,
            sections=[
                (
                    "__text",
                    "__TEXT",
                    CODE_OFF,
                    len(code),
                    CODE_OFF,
                    4,
                    0,
                    S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
                )
            ],
        ),
        segment_64_cmd(
            "__DATA",
            PAGE,
            PAGE,
            PAGE,
            PAGE,
            PROT_RW,
            PROT_RW,
            sections=[("__data", "__DATA", PAGE, PAGE, PAGE, 3, 0, 0)],
        ),
        lc_string_cmd(LC_ID_DYLINKER, id_path, 12),
        unix_thread_cmd(CODE_OFF),
    ]
    return pack_macho(MH_DYLINKER, MH_NOUNDEFS, commands, code)


def build_main(code: bytes) -> bytes:
    commands = [
        segment_64_cmd("__PAGEZERO", 0, PAGEZERO_SIZE, 0, 0, 0, 0),
        segment_64_cmd(
            "__TEXT",
            TEXT_BASE,
            PAGE,
            0,
            PAGE,
            PROT_RX,
            PROT_RX,
            sections=[
                (
                    "__text",
                    "__TEXT",
                    TEXT_BASE + CODE_OFF,
                    len(code),
                    CODE_OFF,
                    4,
                    0,
                    S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
                )
            ],
        ),
        lc_string_cmd(LC_LOAD_DYLINKER, "/usr/lib/dyld", 12),
        dylib_cmd("/usr/lib/libSystem.B.dylib"),
        main_cmd(CODE_OFF),
    ]
    return pack_macho(MH_EXECUTE, 0x00200000 | MH_NOUNDEFS, commands, code)


def build_arm64_decoy() -> bytes:
    return struct.pack(
        "<8I", MH_MAGIC_64, CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, MH_EXECUTE, 0, 0, 0, 0
    )


def build_fat(slices: list[tuple[int, int, bytes]]) -> bytes:
    header_size = 8 + 20 * len(slices)
    cursor = align_up(header_size, PAGE)
    placements = []
    for cputype, cpusubtype, data in slices:
        offset = align_up(cursor, PAGE)
        placements.append((cputype, cpusubtype, offset, len(data), data))
        cursor = align_up(offset + len(data), PAGE)
    out = bytearray(cursor)
    struct.pack_into(">II", out, 0, FAT_MAGIC, len(slices))
    for idx, (cputype, cpusubtype, offset, size, data) in enumerate(placements):
        struct.pack_into(
            ">IIIII", out, 8 + 20 * idx, cputype, cpusubtype, offset, size, 12
        )
        out[offset:offset + size] = data
    return bytes(out)


def main(argv: list[str] | None = None) -> int:
    script_dir = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--asm-dir", default=str(script_dir))
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args(argv)

    asm_dir = Path(args.asm_dir)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    dyld_code = assemble_guest(asm_dir / "dyld_guest.S")
    main_code = assemble_guest(asm_dir / "main_bad.S")

    dyld_thin = build_dyld(dyld_code, "/usr/lib/dyld")
    dyld_bad_id = build_dyld(dyld_code, "/usr/lib/other")
    main_bad = build_main(main_code)
    main_bad_fat = build_fat(
        [
            (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, build_arm64_decoy()),
            (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, main_bad),
        ]
    )

    (out_dir / "dyld_thin.macho").write_bytes(dyld_thin)
    (out_dir / "dyld_bad_id.macho").write_bytes(dyld_bad_id)
    (out_dir / "main_bad.macho").write_bytes(main_bad)
    (out_dir / "main_bad_fat.macho").write_bytes(main_bad_fat)
    print(
        f"make_d1_fixtures: dyld_code={len(dyld_code)}B main_code={len(main_code)}B "
        f"dyld={len(dyld_thin)}B main={len(main_bad)}B fat={len(main_bad_fat)}B "
        f"out={out_dir}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
