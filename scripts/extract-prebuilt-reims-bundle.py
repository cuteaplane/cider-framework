# SPDX-License-Identifier: GPL-3.0-or-later
"""Extract the signed universal reims-graphics.bundle embedded in RgfxGate.

RgfxGate.kext carries its guest Metal bundle as a Mach-O payload: the
rgfx_payload::kFiles table (24-byte PayloadFile entries) in __DATA_CONST,__const
pairs a relative path pointer with a data pointer, a byte count and the exec and
wire-version-marker flags. The pointers are chained-fixup rebases, so this reads
them from the binary's LC_DYLD_CHAINED_FIXUPS metadata instead of relying on
fixed file offsets. The table is located through rgfx_payload::kFiles in the
symbol table, with a structural scan of __DATA_CONST,__const as a fallback if
the binary is stripped.

The extracted tree is replaced atomically and is deterministic (same bytes,
modes and fixed timestamps on every run). It is build output: never commit it.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import plistlib
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path, PurePosixPath

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INPUT = (
    REPO_ROOT
    / "work/src/reims-vgpu/guest/prebuilt-arm64e/RgfxGate.kext/Contents/MacOS/RgfxGate"
)
DEFAULT_OUTPUT = REPO_ROOT / "work/arm64e-root-extras/reims-graphics.bundle"

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_MASK = 0x00FFFFFF
CPU_SUBTYPE_ARM64E = 2
LC_SYMTAB = 0x02
LC_SEGMENT_64 = 0x19
LC_DYLD_CHAINED_FIXUPS = 0x80000034
PAYLOAD_FILE_SIZE = 24  # PayloadFile: char*, uint8_t*, uint32_t, uint8_t, uint8_t, pad
MAX_TEXT_LENGTH = 4096
MAX_PAYLOAD_FILES = 1024
# A fixed non-zero timestamp (2000-01-01 UTC) keeps runs reproducible without
# using 0, which some consumers treat as an unset modification time.
FIXED_MTIME_NS = 946684800 * 1_000_000_000

# dyld_chained_starts_in_segment.pointer_format values (mach-o/fixup-chains.h).
POINTER_FORMAT_NAMES = {
    1: "DYLD_CHAINED_PTR_ARM64E",
    2: "DYLD_CHAINED_PTR_64",
    6: "DYLD_CHAINED_PTR_64_OFFSET",
    7: "DYLD_CHAINED_PTR_ARM64E_KERNEL",
    8: "DYLD_CHAINED_PTR_64_KERNEL_CACHE",
    9: "DYLD_CHAINED_PTR_ARM64E_USERLAND",
    12: "DYLD_CHAINED_PTR_ARM64E_USERLAND24",
}


class ExtractError(Exception):
    pass


def fail(message: str) -> None:
    raise ExtractError(message)


def decode_cstr(raw: bytes, what: str) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        fail(f"{what}: not UTF-8: {exc}")


class Segment:
    def __init__(self, index, name, vmaddr, vmsize, fileoff, filesize, sections):
        self.index = index
        self.name = name
        self.vmaddr = vmaddr
        self.vmsize = vmsize
        self.fileoff = fileoff
        self.filesize = filesize
        self.sections = sections


class Section:
    def __init__(self, segname, sectname, addr, size, offset, flags):
        self.segname = segname
        self.sectname = sectname
        self.addr = addr
        self.size = size
        self.offset = offset
        self.flags = flags


class Symbol:
    def __init__(self, name, n_type, n_sect, n_value):
        self.name = name
        self.n_type = n_type
        self.n_sect = n_sect
        self.n_value = n_value


class MachO:
    def __init__(self, path: Path, data: bytes):
        self.path = path
        self.data = data
        self.segments: list[Segment] = []
        self.sections: list[Section] = []
        self.symtab = None
        self.chained_fixups = None
        self.cputype = 0
        self.cpusubtype = 0
        self.filetype = 0
        self._parse()

    def _parse(self) -> None:
        data = self.data
        if len(data) < 32:
            fail(f"{self.path}: too small to be a Mach-O file")
        magic = struct.unpack_from("<I", data, 0)[0]
        if magic == 0xCAFEBABE:
            fail(f"{self.path}: expected a thin arm64e kext Mach-O, found a fat binary")
        if magic != MH_MAGIC_64:
            fail(
                f"{self.path}: expected thin 64-bit little-endian Mach-O "
                f"(magic 0x{MH_MAGIC_64:08x}), found 0x{magic:08x}"
            )
        (
            self.cputype,
            self.cpusubtype,
            self.filetype,
            ncmds,
            sizeofcmds,
            _flags,
            _reserved,
        ) = struct.unpack_from("<IIIIIII", data, 4)
        if self.cputype != CPU_TYPE_ARM64:
            fail(
                f"{self.path}: expected arm64 Mach-O (cputype 0x{CPU_TYPE_ARM64:08x}), "
                f"found 0x{self.cputype:08x}"
            )
        subtype = self.cpusubtype & CPU_SUBTYPE_MASK
        if subtype != CPU_SUBTYPE_ARM64E:
            fail(
                f"{self.path}: expected arm64e Mach-O (cpusubtype {CPU_SUBTYPE_ARM64E}), "
                f"found subtype {subtype}"
            )
        cmd_off = 32
        cmd_end = 32 + sizeofcmds
        if cmd_end > len(data):
            fail(
                f"{self.path}: load commands extend past end of file "
                f"({cmd_end} > {len(data)})"
            )
        for index in range(ncmds):
            if cmd_off + 8 > cmd_end:
                fail(f"{self.path}: load command {index} is truncated")
            cmd, cmdsize = struct.unpack_from("<II", data, cmd_off)
            if cmdsize < 8 or cmd_off + cmdsize > cmd_end:
                fail(
                    f"{self.path}: load command {index} has invalid size {cmdsize} "
                    f"at offset {cmd_off}"
                )
            if cmd == LC_SEGMENT_64:
                self._parse_segment(index, cmd_off, cmdsize)
            elif cmd == LC_SYMTAB:
                if cmdsize < 24:
                    fail(f"{self.path}: LC_SYMTAB is too small ({cmdsize})")
                self.symtab = struct.unpack_from("<IIII", data, cmd_off + 8)
            elif cmd == LC_DYLD_CHAINED_FIXUPS:
                if cmdsize < 16:
                    fail(f"{self.path}: LC_DYLD_CHAINED_FIXUPS is too small ({cmdsize})")
                self.chained_fixups = struct.unpack_from("<II", data, cmd_off + 8)
            cmd_off += cmdsize
        if not self.segments:
            fail(f"{self.path}: Mach-O has no LC_SEGMENT_64 load commands")

    def _parse_segment(self, index: int, cmd_off: int, cmdsize: int) -> None:
        if cmdsize < 72:
            fail(f"{self.path}: LC_SEGMENT_64 at {cmd_off} is too small ({cmdsize})")
        data = self.data
        segname = decode_cstr(data[cmd_off + 8 : cmd_off + 24].split(b"\0", 1)[0],
                              f"{self.path}: segment name")
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, cmd_off + 24)
        nsects = struct.unpack_from("<I", data, cmd_off + 64)[0]
        if fileoff + filesize > len(data):
            fail(
                f"{self.path}: segment {segname!r} file range "
                f"[0x{fileoff:x}, 0x{fileoff + filesize:x}) exceeds file size 0x{len(data):x}"
            )
        sections = []
        sec_off = cmd_off + 72
        for s in range(nsects):
            if sec_off + 80 > cmd_off + cmdsize:
                fail(f"{self.path}: segment {segname!r} section {s} runs past load command")
            sectname = decode_cstr(
                data[sec_off : sec_off + 16].split(b"\0", 1)[0],
                f"{self.path}: section name",
            )
            ssegname = decode_cstr(
                data[sec_off + 16 : sec_off + 32].split(b"\0", 1)[0],
                f"{self.path}: section segment name",
            )
            addr, size = struct.unpack_from("<QQ", data, sec_off + 32)
            offset, _align, _reloff, _nreloc, flags, _r1, _r2, _r3 = struct.unpack_from(
                "<IIIIIIII", data, sec_off + 48
            )
            sections.append(Section(ssegname, sectname, addr, size, offset, flags))
            sec_off += 80
        self.segments.append(Segment(index, segname, vmaddr, vmsize, fileoff, filesize, sections))
        self.sections.extend(sections)

    def symbol_list(self) -> list[Symbol]:
        if self.symtab is None:
            return []
        symoff, nsyms, stroff, strsize = self.symtab
        data = self.data
        if symoff + nsyms * 16 > len(data) or stroff + strsize > len(data):
            fail(f"{self.path}: LC_SYMTAB ranges exceed file size")
        out = []
        for i in range(nsyms):
            n_strx, n_type, n_sect, _n_desc, n_value = struct.unpack_from(
                "<IBBHQ", data, symoff + i * 16
            )
            if n_strx >= strsize:
                continue
            start = stroff + n_strx
            end = data.find(b"\0", start, stroff + strsize)
            if end < 0:
                end = stroff + strsize
            try:
                name = data[start:end].decode("utf-8", "replace")
            except Exception:  # pragma: no cover - decode with replace never fails
                continue
            out.append(Symbol(name, n_type, n_sect, n_value))
        return out

    def find_symbol(self, leaf: str, exact: str) -> Symbol | None:
        defined = [
            s
            for s in self.symbol_list()
            if (s.n_type & 0x0E) == 0x0E and s.n_sect != 0 and s.n_value != 0
        ]
        for s in defined:
            if s.name == exact:
                return s
        matches = [s for s in defined if "rgfx_payload" in s.name and leaf in s.name]
        if not matches:
            return None
        values = {s.n_value for s in matches}
        if len(values) != 1:
            names = ", ".join(sorted(s.name for s in matches))
            fail(f"{self.path}: ambiguous {leaf} symbols: {names}")
        return matches[0]

    def image_base(self) -> int:
        for seg in self.segments:
            if seg.name == "__TEXT":
                return seg.vmaddr
        return min(seg.vmaddr for seg in self.segments)

    def va_to_offset(self, va: int, size: int = 0, what: str = "address") -> int:
        for seg in self.segments:
            if seg.fileoff == 0 and seg.filesize == 0:
                continue
            if seg.vmaddr <= va and va + size <= seg.vmaddr + seg.filesize:
                off = seg.fileoff + (va - seg.vmaddr)
                if off + size <= len(self.data):
                    return off
        fail(
            f"{self.path}: {what} 0x{va:x} (size {size}) is not inside a file-backed "
            "Mach-O segment"
        )

    def section_for_va(self, va: int) -> Section | None:
        for sec in self.sections:
            if sec.addr <= va < sec.addr + sec.size:
                return sec
        return None

    def segment_index_for_va(self, va: int) -> int | None:
        for seg in self.segments:
            if seg.vmaddr <= va < seg.vmaddr + max(seg.vmsize, seg.filesize):
                return seg.index
        return None

    def pointer_format_for_segment(self, segment_index: int) -> int | None:
        if self.chained_fixups is None:
            return None
        dataoff, datasize = self.chained_fixups
        data = self.data
        if datasize < 28 or dataoff + datasize > len(data):
            fail(f"{self.path}: LC_DYLD_CHAINED_FIXUPS range [0x{dataoff:x}, +{datasize}) invalid")
        (
            fixups_version,
            starts_offset,
            _imports_offset,
            _symbols_offset,
            _imports_count,
            _imports_format,
            _symbols_format,
        ) = struct.unpack_from("<7I", data, dataoff)
        if fixups_version != 0:
            fail(f"{self.path}: unsupported chained fixups version {fixups_version}")
        if starts_offset + 4 > datasize:
            fail(f"{self.path}: chained starts offset 0x{starts_offset:x} is out of range")
        image_off = dataoff + starts_offset
        seg_count = struct.unpack_from("<I", data, image_off)[0]
        if seg_count > len(self.segments):
            fail(
                f"{self.path}: chained fixups name {seg_count} segments, "
                f"Mach-O has {len(self.segments)}"
            )
        if image_off + 4 + seg_count * 4 > dataoff + datasize:
            fail(f"{self.path}: chained seg_info_offset table runs past fixups payload")
        offsets = struct.unpack_from(f"<{seg_count}I", data, image_off + 4)
        if segment_index >= seg_count or offsets[segment_index] == 0:
            return None
        seg_off = image_off + offsets[segment_index]
        if seg_off + 22 > dataoff + datasize:
            fail(f"{self.path}: chained starts in segment {segment_index} are truncated")
        size, page_size, pointer_format, _segment_offset, _max_valid, page_count = struct.unpack_from(
            "<IHHQIH", data, seg_off
        )
        if size < 22 or seg_off + size > dataoff + datasize:
            fail(f"{self.path}: chained starts in segment {segment_index} have invalid size {size}")
        if page_size == 0 or page_count == 0:
            return None
        return pointer_format


def decode_chained_rebase(raw: int, pointer_format: int | None, image_base: int,
                          what: str) -> int:
    """Decode one chained-fixup rebase pointer to a VM address.

    RgfxGate's arm64e kext uses DYLD_CHAINED_PTR_ARM64E_KERNEL (7): an
    unauthenticated rebase has its 43-bit VM-offset target in the low bits
    (bits 0..42; the payload pointers use only the low 36), next/bind/auth in
    the top bits. 64-bit kernel-cache rebases use a 30-bit target, and the
    generic 64-bit rebases use 36 bits. For an unknown/absent format fall back
    to the low 36 bits, as the payload pointers carry no bind/auth bits.
    """
    fmt = pointer_format
    if fmt in (8, 11):
        if raw >> 63:
            fail(f"{what}: expected a rebase fixup, got a bind pointer 0x{raw:016x}")
        return raw & 0x3FFFFFFF
    if fmt in (1, 7, 9, 10, 12):
        auth = (raw >> 63) & 1
        bind = (raw >> 62) & 1
        if bind:
            fail(f"{what}: expected a rebase fixup, got a bind pointer 0x{raw:016x}")
        if auth:
            target = raw & 0xFFFFFFFF
        else:
            target = raw & ((1 << 43) - 1)
        if fmt in (7, 9, 12):
            target += image_base
        return target
    if fmt in (None, 2, 6):
        if raw >> 63:
            fail(f"{what}: expected a rebase fixup, got a bind pointer 0x{raw:016x}")
        target = raw & 0xFFFFFFFFF
        if fmt == 6:
            target += image_base
        return target
    name = POINTER_FORMAT_NAMES.get(fmt, f"format {fmt}")
    fail(f"{what}: unsupported chained pointer format {name}")


def read_c_string(macho: MachO, va: int, what: str) -> str:
    off = macho.va_to_offset(va, 1, what)
    end = macho.data.find(b"\0", off, min(len(macho.data), off + MAX_TEXT_LENGTH))
    if end < 0:
        fail(f"{what}: string at 0x{va:x} is not NUL-terminated within {MAX_TEXT_LENGTH} bytes")
    text = decode_cstr(macho.data[off:end], what)
    if not text:
        fail(f"{what}: empty string at 0x{va:x}")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        fail(f"{what}: control character in string at 0x{va:x}: {text!r}")
    return text


def validate_rel_path(rel: str, what: str) -> None:
    if not rel or rel.startswith("/") or rel.endswith("/"):
        fail(f"{what}: invalid relative path {rel!r}")
    p = PurePosixPath(rel)
    if p.is_absolute() or str(p) != rel:
        fail(f"{what}: non-normalized relative path {rel!r}")
    if any(part in ("", ".", "..") for part in p.parts):
        fail(f"{what}: unsafe relative path {rel!r}")


def parse_payload_entry(macho: MachO, file_off: int, pointer_format: int | None,
                        image_base: int, what: str) -> dict:
    if file_off + PAYLOAD_FILE_SIZE > len(macho.data):
        fail(f"{what}: PayloadFile entry at file offset 0x{file_off:x} is truncated")
    rel_raw, data_raw, size, is_exec, is_marker, pad = struct.unpack_from(
        "<QQIBB2s", macho.data, file_off
    )
    if pad != b"\0\0":
        fail(f"{what}: struct padding is not zero ({pad.hex()})")
    if is_exec not in (0, 1) or is_marker not in (0, 1):
        fail(f"{what}: invalid flags is_exec={is_exec} is_marker={is_marker}")
    rel_va = decode_chained_rebase(rel_raw, pointer_format, image_base, f"{what} path pointer")
    data_va = decode_chained_rebase(data_raw, pointer_format, image_base, f"{what} data pointer")
    rel = read_c_string(macho, rel_va, f"{what} path")
    validate_rel_path(rel, what)
    data_off = macho.va_to_offset(data_va, size, f"{what} data for {rel}")
    return {
        "rel": rel,
        "data_va": data_va,
        "data": macho.data[data_off : data_off + size],
        "size": size,
        "is_exec": bool(is_exec),
        "is_marker": bool(is_marker),
    }


def find_payload_table(macho: MachO) -> tuple[int, int | None, int, int | None, str]:
    """Return (kFiles VA, pointer format, image base, kDirs VA, source description)."""
    kfiles_sym = macho.find_symbol("kFiles", "__ZN12rgfx_payloadL6kFilesE")
    kdirs_sym = macho.find_symbol("kDirs", "__ZN12rgfx_payloadL5kDirsE")
    if kfiles_sym is not None:
        va = kfiles_sym.n_value
        sec = macho.section_for_va(va)
        if sec is None or sec.segname != "__DATA_CONST" or sec.sectname != "__const":
            where = "unknown section" if sec is None else f"{sec.segname},{sec.sectname}"
            fail(
                f"{macho.path}: kFiles symbol 0x{va:x} is in {where}, "
                "expected __DATA_CONST,__const"
            )
        seg_index = macho.segment_index_for_va(va)
        if seg_index is None:
            fail(f"{macho.path}: kFiles symbol 0x{va:x} is not in any segment")
        fmt = macho.pointer_format_for_segment(seg_index)
        kdirs_va = kdirs_sym.n_value if kdirs_sym is not None else None
        return va, fmt, macho.image_base(), kdirs_va, "symbol"

    # Stripped binary: scan __DATA_CONST,__const for a valid PayloadFile table.
    candidates = []
    for sec in macho.sections:
        if sec.segname != "__DATA_CONST" or sec.sectname != "__const" or sec.size < PAYLOAD_FILE_SIZE:
            continue
        start = sec.addr
        if start + sec.size > 0 and sec.offset + sec.size > len(macho.data):
            fail(f"{macho.path}: section __DATA_CONST,__const exceeds file size")
        seg_index = macho.segment_index_for_va(start)
        fmt = macho.pointer_format_for_segment(seg_index) if seg_index is not None else None
        base = macho.image_base()
        sec_off = macho.va_to_offset(start, sec.size, "__DATA_CONST,__const")
        for rel_off in range(0, sec.size - PAYLOAD_FILE_SIZE + 1, 8):
            off = sec_off + rel_off
            entries = []
            for i in range(MAX_PAYLOAD_FILES):
                if rel_off + (i + 1) * PAYLOAD_FILE_SIZE > sec.size:
                    break
                try:
                    entry = parse_payload_entry(
                        macho, off + i * PAYLOAD_FILE_SIZE, fmt, base,
                        f"candidate 0x{start + rel_off:x} entry {i}",
                    )
                except ExtractError:
                    # The record after the table is the kDirs pointer array (or
                    # unrelated __const data), so a valid prefix ends the scan.
                    break
                if entry["rel"] in {e["rel"] for e in entries}:
                    break
                entries.append(entry)
            if len(entries) < 3:
                continue
            paths = {e["rel"] for e in entries}
            if (
                "Contents/Info.plist" in paths
                and "Contents/MacOS/reims-graphics" in paths
                and any(e["is_marker"] for e in entries)
            ):
                candidates.append((start + rel_off, fmt, base, None, "scan", len(entries)))
                break
    if not candidates:
        fail(
            f"{macho.path}: no rgfx_payload::kFiles symbol and no PayloadFile table "
            "found in __DATA_CONST,__const"
        )
    if len(candidates) > 1:
        where = ", ".join(hex(c[0]) for c in candidates)
        fail(f"{macho.path}: multiple PayloadFile table candidates in __DATA_CONST,__const: {where}")
    va, fmt, base, kdirs_va, source, _count = candidates[0]
    return va, fmt, base, kdirs_va, source


def extract_entries(macho: MachO, kfiles_va: int, pointer_format: int | None,
                    image_base: int, kdirs_va: int | None, source: str) -> list[dict]:
    sec = macho.section_for_va(kfiles_va)
    if sec is None:
        fail(f"{macho.path}: PayloadFile table 0x{kfiles_va:x} is outside all sections")
    table_off = macho.va_to_offset(kfiles_va, 1, "rgfx_payload::kFiles")
    sec_end_off = macho.va_to_offset(
        sec.addr, sec.size, f"section {sec.segname},{sec.sectname}"
    ) + sec.size
    max_entries = None
    if kdirs_va is not None and kdirs_va > kfiles_va:
        diff = kdirs_va - kfiles_va
        if diff % PAYLOAD_FILE_SIZE == 0:
            max_entries = diff // PAYLOAD_FILE_SIZE
    entries: list[dict] = []
    seen = set()
    off = table_off
    while True:
        if max_entries is not None and len(entries) >= max_entries:
            break
        if max_entries is None and len(entries) >= MAX_PAYLOAD_FILES:
            fail(f"{macho.path}: PayloadFile table has more than {MAX_PAYLOAD_FILES} entries")
        if off + PAYLOAD_FILE_SIZE > sec_end_off:
            if max_entries is not None:
                fail(
                    f"{macho.path}: kFiles/kDirs symbol span asks for {max_entries} entries, "
                    "but the table runs past __DATA_CONST,__const"
                )
            break
        where = f"{source} PayloadFile entry {len(entries)} at 0x{kfiles_va + (off - table_off):x}"
        try:
            entry = parse_payload_entry(macho, off, pointer_format, image_base, where)
        except ExtractError as exc:
            if max_entries is not None:
                raise
            if not entries:
                raise
            # Table end: the next 24-byte record is not a valid PayloadFile.
            break
        if entry["rel"] in seen:
            fail(f"{where}: duplicate path {entry['rel']!r}")
        seen.add(entry["rel"])
        entries.append(entry)
        off += PAYLOAD_FILE_SIZE
    if not entries:
        fail(f"{macho.path}: PayloadFile table at 0x{kfiles_va:x} is empty")
    return entries


def validate_bundle(entries: list[dict]) -> tuple[dict, str]:
    by_path = {e["rel"]: e for e in entries}
    required = ("Contents/Info.plist", "Contents/MacOS/reims-graphics")
    for rel in required:
        if rel not in by_path:
            fail(f"embedded payload is missing required file {rel!r}")
    if "Contents/_CodeSignature/CodeResources" not in by_path:
        fail("embedded payload is missing Contents/_CodeSignature/CodeResources (unsigned bundle)")
    try:
        info = plistlib.loads(by_path["Contents/Info.plist"]["data"])
    except Exception as exc:
        fail(f"Contents/Info.plist is not a valid plist: {exc}")
    if not isinstance(info, dict):
        fail("Contents/Info.plist root is not a dictionary")
    exe_name = info.get("CFBundleExecutable")
    if exe_name != "reims-graphics":
        fail(f"Contents/Info.plist CFBundleExecutable is {exe_name!r}, expected 'reims-graphics'")
    expected_exec = f"Contents/MacOS/{exe_name}"
    if expected_exec not in by_path or not by_path[expected_exec]["is_exec"]:
        fail(f"embedded payload does not mark {expected_exec!r} as the executable")
    execs = [e["rel"] for e in entries if e["is_exec"]]
    if execs != [expected_exec]:
        fail(f"expected exactly one executable {expected_exec!r}, found {execs}")
    markers = [e for e in entries if e["is_marker"]]
    if len(markers) != 1:
        fail(f"expected exactly one wire-version marker, found {[e['rel'] for e in markers]}")
    marker = markers[0]["rel"]
    match = re.fullmatch(r"Contents/Resources/wire-version-(\d+)", marker)
    if not match:
        fail(f"wire-version marker has unexpected path {marker!r}")
    wire_version = match.group(1)
    return info, wire_version


def extract(payload: bytes, entries: list[dict], out_dir: Path) -> None:
    out_dir = Path(out_dir)
    out_dir.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_dir.parent / f".{out_dir.name}.tmp-{os.getpid()}"
    if tmp.exists() or tmp.is_symlink():
        if tmp.is_dir() and not tmp.is_symlink():
            shutil.rmtree(tmp)
        else:
            tmp.unlink()
    try:
        tmp.mkdir(mode=0o755)
        os.chmod(tmp, 0o755)
        dirs = [tmp]
        for entry in entries:
            rel = entry["rel"]
            dest = tmp.joinpath(*PurePosixPath(rel).parts)
            missing = []
            parent = dest.parent
            while not parent.exists():
                missing.append(parent)
                parent = parent.parent
            for directory in reversed(missing):
                directory.mkdir(mode=0o755)
                os.chmod(directory, 0o755)
                dirs.append(directory)
            mode = 0o755 if entry["is_exec"] else 0o644
            with open(dest, "xb") as handle:
                handle.write(entry["data"])
            os.chmod(dest, mode)
            os.utime(dest, ns=(FIXED_MTIME_NS, FIXED_MTIME_NS))
        for directory in sorted(dirs, key=lambda p: len(p.parts), reverse=True):
            os.utime(directory, ns=(FIXED_MTIME_NS, FIXED_MTIME_NS))
        if out_dir.is_symlink() or out_dir.is_file():
            out_dir.unlink()
        elif out_dir.exists():
            shutil.rmtree(out_dir)
        os.replace(tmp, out_dir)
    except BaseException:
        if tmp.is_dir():
            shutil.rmtree(tmp, ignore_errors=True)
        elif tmp.exists() or tmp.is_symlink():
            try:
                tmp.unlink()
            except OSError:
                pass
        raise


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def tree_digest(bundle: Path) -> tuple[str, list[tuple[str, int, str]]]:
    files = []
    for path in sorted(bundle.rglob("*")):
        if path.is_dir():
            continue
        rel = path.relative_to(bundle).as_posix()
        mode = path.stat().st_mode & 0o777
        files.append((rel, mode, sha256_file(path)))
    digest = hashlib.sha256()
    for rel, mode, sha in files:
        digest.update(f"{rel} {mode:04o} {sha}\n".encode())
    return digest.hexdigest(), files


def fat_slices(path: Path) -> list[str]:
    with open(path, "rb") as handle:
        header = handle.read(8)
        if len(header) < 8:
            fail(f"{path}: too small for a Mach-O header")
        magic_be = struct.unpack_from(">I", header, 0)[0]
        if magic_be == FAT_MAGIC:
            nfat = struct.unpack_from(">I", header, 4)[0]
            slices = []
            for _ in range(nfat):
                entry = handle.read(20)
                if len(entry) != 20:
                    fail(f"{path}: truncated fat_arch table")
                cputype, cpusubtype, _offset, _size, _align = struct.unpack(">iiIII", entry)
                slices.append(slice_name(cputype, cpusubtype))
            return slices
        if magic_be == FAT_MAGIC_64:
            nfat = struct.unpack_from(">I", header, 4)[0]
            slices = []
            for _ in range(nfat):
                entry = handle.read(32)
                if len(entry) != 32:
                    fail(f"{path}: truncated fat_arch_64 table")
                cputype, cpusubtype, _offset, _size, _align, _reserved = struct.unpack(
                    ">iiQQII", entry
                )
                slices.append(slice_name(cputype, cpusubtype))
            return slices
        magic_le = struct.unpack_from("<I", header, 0)[0]
        if magic_le != MH_MAGIC_64:
            fail(f"{path}: not a thin 64-bit Mach-O or fat Mach-O (magic 0x{magic_be:08x})")
        cputype, cpusubtype = struct.unpack_from("<ii", header, 4)
        return [slice_name(cputype, cpusubtype)]


def slice_name(cputype: int, cpusubtype: int) -> str:
    subtype = cpusubtype & CPU_SUBTYPE_MASK
    if cputype == CPU_TYPE_ARM64:
        if subtype == CPU_SUBTYPE_ARM64E:
            return "arm64e"
        return "arm64"
    return f"cputype(0x{cputype & 0xFFFFFFFF:08x}, subtype 0x{subtype:x})"


def verify_executable(exec_path: Path) -> list[str]:
    slices = fat_slices(exec_path)
    missing = sorted({"arm64e", "arm64"} - set(slices))
    if missing:
        fail(
            f"{exec_path}: expected universal arm64e+arm64 binary, found slices "
            f"{', '.join(slices) or 'none'} (missing {', '.join(missing)})"
        )
    print(f"  slices (fat header): {' '.join(slices)}")
    lipo = shutil.which("llvm-lipo-21") or shutil.which("llvm-lipo") or shutil.which("lipo")
    if lipo:
        result = subprocess.run([lipo, "-archs", str(exec_path)],
                                capture_output=True, text=True)
        output = (result.stdout + result.stderr).strip()
        if result.returncode != 0:
            fail(f"{lipo} -archs failed ({result.returncode}): {output}")
        print(f"  {Path(lipo).name} -archs: {output}")
        tokens = set(output.split())
        missing_tool = sorted({"arm64e", "arm64"} - tokens)
        if missing_tool:
            fail(
                f"{lipo} -archs did not report {', '.join(missing_tool)} "
                f"(output: {output!r}; fat header says {', '.join(slices)})"
            )
    else:
        print("  warning: llvm-lipo-21/lipo not found; fat header was verified internally")
    file_tool = shutil.which("file")
    if file_tool:
        result = subprocess.run([file_tool, str(exec_path)], capture_output=True, text=True)
        output = (result.stdout + result.stderr).strip()
        if result.returncode != 0:
            fail(f"file failed ({result.returncode}): {output}")
        print(f"  file: {output}")
        if not (re.search(r"(?<![A-Za-z0-9_])arm64e(?![A-Za-z0-9_])", output) and
                re.search(r"(?<![A-Za-z0-9_])arm64(?![A-Za-z0-9_])", output)):
            fail(f"file did not identify both arm64e and arm64 slices: {output!r}")
    else:
        print("  warning: file tool not found; fat header was verified internally")
    return slices


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Extract the embedded universal reims-graphics.bundle from prebuilt RgfxGate."
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=DEFAULT_INPUT,
        help=f"arm64e RgfxGate Mach-O kext (default: {DEFAULT_INPUT.relative_to(REPO_ROOT)})",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help=f"output bundle directory (default: {DEFAULT_OUTPUT.relative_to(REPO_ROOT)})",
    )
    args = parser.parse_args(argv)
    input_path = args.input
    output_path = args.output
    try:
        if not input_path.is_file():
            fail(f"input RgfxGate not found: {input_path}")
        raw = input_path.read_bytes()
        macho = MachO(input_path, raw)
        kfiles_va, pointer_format, image_base, kdirs_va, source = find_payload_table(macho)
        fmt_name = POINTER_FORMAT_NAMES.get(
            pointer_format, f"format {pointer_format}" if pointer_format is not None else "none"
        )
        entries = extract_entries(
            macho, kfiles_va, pointer_format, image_base, kdirs_va, source
        )
        info, wire_version = validate_bundle(entries)
        print(f"input: {input_path}")
        print(f"  sha256: {hashlib.sha256(raw).hexdigest()}")
        print(
            f"  macho: arm64e kext, {len(entries)} payload files, "
            f"kFiles=0x{kfiles_va:x} ({source}), "
            f"pointer_format={pointer_format} ({fmt_name})"
        )
        kBundlePath = macho.find_symbol("kBundlePath", "__ZN12rgfx_payloadL11kBundlePathE")
        if kBundlePath is not None:
            bundle_path = read_c_string(macho, kBundlePath.n_value, "kBundlePath")
            print(f"  kBundlePath: {bundle_path}")
        print(
            "  bundle: "
            f"{info.get('CFBundleIdentifier', '?')} "
            f"version {info.get('CFBundleShortVersionString', '?')}, "
            f"NSPrincipalClass={info.get('NSPrincipalClass', '?')}, "
            f"wire-version-{wire_version}"
        )
        extract(raw, entries, output_path)
        digest, files = tree_digest(output_path)
        print(f"output: {output_path}")
        for rel, mode, sha in files:
            print(f"  {mode:04o} {sha}  {rel}")
        exec_path = output_path / "Contents/MacOS/reims-graphics"
        print(f"  sha256(reims-graphics): {sha256_file(exec_path)}")
        print(f"  bundle manifest sha256: {digest}")
        verify_executable(exec_path)
    except ExtractError as exc:
        print(f"extract-prebuilt-reims-bundle: error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"extract-prebuilt-reims-bundle: error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
