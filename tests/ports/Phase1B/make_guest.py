#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build Cider Framework Phase 1B dynamic Mach-O guest fixtures.

Assembles guest.S with host GNU as (--64), extracts .text, and wraps the code
in a real x86_64 dynamic MH_EXECUTE Mach-O:

  __PAGEZERO  vm 0x000000000, size 4 GiB, no access
  __TEXT      vm 0x100000000, fileoff 0x0000, filesize 0x1000, RX
              section __text at entryoff 0x400
  __DATA      vm 0x100001000, fileoff 0x1000, filesize 0x1000, RW
              section __data

plus LC_MAIN (entryoff 0x400, stacksize 8 MiB), LC_LOAD_DYLINKER
("/usr/lib/dyld") and LC_LOAD_DYLIB ("/usr/lib/libSystem.B.dylib").

Also emits a FAT universal container (FAT_MAGIC, big-endian fat_arch) with an
arm64 decoy slice + the verified x86_64 dynamic slice, and an arm64-only FAT
for negative slice-selection coverage.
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
DATA_BASE = 0x100001000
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
MH_PIE = 0x00200000

LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0x0C
LC_LOAD_DYLINKER = 0x0E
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
        _type = struct.unpack_from("<I", obj, off + 4)[0]
        sh_offset, sh_size = struct.unpack_from("<QQ", obj, off + 24)
        return name_off, _type, sh_offset, sh_size

    _, _, shstr_off, shstr_size = section_header(e_shstrndx)
    shstr = obj[shstr_off:shstr_off + shstr_size]

    for idx in range(e_shnum):
        name_off, sh_type, sh_offset, sh_size = section_header(idx)
        end = shstr.find(b"\x00", name_off)
        if end < 0:
            end = len(shstr)
        name = shstr[name_off:end].decode("ascii", errors="replace")
        if name in (".rela.text", ".rel.text") and sh_size != 0:
            raise ValueError("guest.S emitted relocations; expected none")
        if name == ".text":
            if sh_type != 1 or sh_size == 0:
                raise ValueError("invalid .text section")
            return obj[sh_offset:sh_offset + sh_size]
    raise ValueError("ELF object has no .text section")


def assemble_guest(asm_path: Path) -> bytes:
    if not asm_path.is_file():
        raise FileNotFoundError(f"missing guest assembly: {asm_path}")
    with tempfile.TemporaryDirectory(prefix="cider_phase1b_as_") as tmpdir:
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


def dylinker_cmd(path: str) -> bytes:
    raw = path.encode("ascii") + b"\x00"
    cmdsize = align_up(12 + len(raw), 8)
    out = bytearray(cmdsize)
    struct.pack_into("<III", out, 0, LC_LOAD_DYLINKER, cmdsize, 12)
    out[12:12 + len(raw)] = raw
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


def main_cmd(entryoff: int, stacksize: int = 0x800000) -> bytes:
    out = bytearray(24)
    struct.pack_into("<IIQQ", out, 0, LC_MAIN, 24, entryoff, stacksize)
    return bytes(out)


def build_dynamic_macho(code: bytes) -> bytes:
    if CODE_OFF + len(code) > PAGE:
        raise ValueError(
            f"guest code {len(code)} bytes does not fit __TEXT after 0x{CODE_OFF:x}"
        )

    commands = bytearray()
    commands += segment_64_cmd(
        "__PAGEZERO", 0, PAGEZERO_SIZE, 0, 0, 0, 0
    )
    commands += segment_64_cmd(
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
    )
    commands += segment_64_cmd(
        "__DATA",
        DATA_BASE,
        PAGE,
        PAGE,
        PAGE,
        PROT_RW,
        PROT_RW,
        sections=[("__data", "__DATA", DATA_BASE, PAGE, PAGE, 3, 0, 0)],
    )
    commands += dylinker_cmd("/usr/lib/dyld")
    commands += dylib_cmd("/usr/lib/libSystem.B.dylib")
    commands += main_cmd(CODE_OFF)

    header_size = 32
    if header_size + len(commands) > CODE_OFF:
        raise ValueError("Mach-O header + load commands exceed CODE_OFF")

    out = bytearray(FILE_SIZE)
    struct.pack_into(
        "<8I",
        out,
        0,
        MH_MAGIC_64,
        CPU_TYPE_X86_64,
        CPU_SUBTYPE_X86_64_ALL,
        MH_EXECUTE,
        6,  # __PAGEZERO, __TEXT, __DATA, LC_LOAD_DYLINKER, LC_LOAD_DYLIB, LC_MAIN
        len(commands),
        MH_PIE,
        0,
    )
    out[header_size:header_size + len(commands)] = commands
    out[CODE_OFF:CODE_OFF + len(code)] = code
    return bytes(out)


def build_arm64_decoy() -> bytes:
    # Structurally valid little-endian arm64 MH_EXECUTE header (no commands).
    return struct.pack(
        "<8I",
        MH_MAGIC_64,
        CPU_TYPE_ARM64,
        CPU_SUBTYPE_ARM64_ALL,
        MH_EXECUTE,
        0,
        0,
        0,
        0,
    )


def build_fat(slices: list[tuple[int, int, bytes]]) -> bytes:
    count = len(slices)
    header_size = 8 + 20 * count
    cursor = align_up(header_size, PAGE)
    placements: list[tuple[int, int, int, int, bytes]] = []
    for cputype, cpusubtype, data in slices:
        offset = align_up(cursor, PAGE)
        placements.append((cputype, cpusubtype, offset, len(data), data))
        cursor = align_up(offset + len(data), PAGE)
    out = bytearray(cursor)
    # FAT_MAGIC: fields stored big-endian in the file; the magic bytes are
    # 0xca 0xfe 0xba 0xbe in big-endian representation of 0xcafebabe.
    struct.pack_into(">II", out, 0, FAT_MAGIC, count)
    for idx, (cputype, cpusubtype, offset, size, data) in enumerate(placements):
        struct.pack_into(
            ">IIIII",
            out,
            8 + 20 * idx,
            cputype,
            cpusubtype,
            offset,
            size,
            12,  # align = 2^12 = 4 KiB
        )
        out[offset:offset + size] = data
    return bytes(out)


def main(argv: list[str] | None = None) -> int:
    script_dir = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--asm", default=str(script_dir / "guest.S"))
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args(argv)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    code = assemble_guest(Path(args.asm))
    thin = build_dynamic_macho(code)
    arm_decoy = build_arm64_decoy()
    fat = build_fat(
        [
            (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, arm_decoy),
            (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, thin),
        ]
    )
    arm_only_fat = build_fat([(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, arm_decoy)])

    (out_dir / "guest_dynamic_thin.macho").write_bytes(thin)
    (out_dir / "guest_dynamic_fat.macho").write_bytes(fat)
    (out_dir / "guest_arm64_only_fat.macho").write_bytes(arm_only_fat)
    print(
        f"make_guest: code={len(code)}B thin={len(thin)}B fat={len(fat)}B "
        f"arm64_fat={len(arm_only_fat)}B out={out_dir}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
