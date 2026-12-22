#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Small repeatable x86_64 Cider CPU benchmark: pure compute vs Darwin syscall.

The guest fixture is assembled from tests/perf/cpu_bench.S and wrapped as a
static Mach-O by reusing tests/ports/A7/make_macho.py (no SDK/firmware). It
uses in-guest RDTSC brackets around two inner loops, so runner process startup,
teardown and the final write(1, ...) are not included:

  * purely computational four-chain 64-bit LCG loop (same machine code bytes
    are also executed natively on the host as a same-machine baseline and the
    returned checksum is compared strictly against an independent closed-form
    calculation);
  * repeated Darwin BSD getpid(20) syscalls (the first PID is established
    outside the timed region; every call in the loop must return CF=0 and that
    exact PID, otherwise the benchmark exits nonzero).

The generated Mach-O output is a fixed little-endian binary result blob parsed
and validated by this script. For the legacy Phase1B runner, --empty-root
supplies a private empty directory as --root (the runner never writes --root)
so the DarwinBridge getpid path is selected; no macOS rootfs is required.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import mmap
import os
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time
import types
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
ASM_PATH = Path(__file__).resolve().parent / "cpu_bench.S"
A7_MAKE_MACHO = REPO_ROOT / "tests" / "ports" / "A7" / "make_macho.py"
PROD_CORE_S = Path(__file__).resolve().parent / "cpu_bench_prod_core.S"
PROD_DRIVER_C = Path(__file__).resolve().parent / "cpu_bench_prod.c"
DEFAULT_ROOTFS = Path("/tmp/mnt/fullroot")
DEFAULT_MACOS_TARGET = "x86_64-apple-macos15.5"
MACHO_PAGE_SIZE = 4096

MAGIC = b"CIDERCPU"
VERSION = 1
HEADER_FORMAT = "<8sIIQQQIIQQ"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)  # 64
SAMPLE_FORMAT = "<QQQ"
SAMPLE_SIZE = struct.calcsize(SAMPLE_FORMAT)  # 24

MASK64 = (1 << 64) - 1
LCG_A = 0x5851F42D4C957F2D
LCG_C = 0x14057B7EF767814F
LCG_SEEDS = (
    0x0123456789ABCDEF,
    0xFEDCBA9876543210,
    0x1111222233334444,
    0x5555666677778888,
)

# x86_64 Darwin BSD-class syscall numbers used by the guest.
DARWIN_BSD_GETPID = 0x2000014


@dataclass
class Fixture:
    work_dir: Path
    obj_path: Path
    macho_path: Path
    code_path: Path
    code: bytes
    symbols: dict[str, tuple[int, int]]
    kind: str = "legacy-static"


class BenchError(RuntimeError):
    pass


def load_a7_make_macho() -> types.ModuleType:
    """Load the A7 fixture generator without writing tests/ports/A7/__pycache__."""
    path = A7_MAKE_MACHO
    if not path.is_file():
        raise BenchError(f"missing A7 Mach-O generator: {path}")
    source = path.read_text(encoding="utf-8")
    module = types.ModuleType("cider_a7_make_macho")
    module.__file__ = str(path)
    # Python 3.14 dataclasses look up the defining module via sys.modules.
    sys.modules[module.__name__] = module
    try:
        exec(compile(source, str(path), "exec"), module.__dict__)
    except Exception:
        sys.modules.pop(module.__name__, None)
        raise
    return module


def elf_symbol_offsets(obj: bytes, wanted: set[str]) -> dict[str, tuple[int, int]]:
    """Return {name: (st_value, st_size)} for wanted symbols in an ELF64 object."""
    if len(obj) < 64 or obj[:4] != b"\x7fELF":
        raise BenchError("assembler output is not an ELF object")
    if obj[4] != 2 or obj[5] != 1:
        raise BenchError("assembler output is not ELF64 little-endian")
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)
    if e_shentsize < 64 or e_shnum == 0 or e_shoff + e_shnum * e_shentsize > len(obj):
        raise BenchError("invalid ELF section header table")
    sections: list[dict[str, int]] = []
    for index in range(e_shnum):
        off = e_shoff + index * e_shentsize
        (
            name_off,
            sh_type,
            sh_flags,
            sh_addr,
            sh_offset,
            sh_size,
            sh_link,
            sh_info,
            sh_align,
            sh_entsize,
        ) = struct.unpack_from("<IIQQQQIIQQ", obj, off)
        sections.append(
            {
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
            }
        )
    symtab = next((s for s in sections if s["type"] == 2), None)
    if symtab is None or symtab["link"] >= len(sections):
        raise BenchError("ELF object has no usable .symtab")
    strtab_sec = sections[symtab["link"]]
    strtab = obj[strtab_sec["offset"] : strtab_sec["offset"] + strtab_sec["size"]]
    entsize = symtab["entsize"] or 24
    found: dict[str, tuple[int, int]] = {}
    end_off = symtab["offset"] + symtab["size"]
    for off in range(symtab["offset"], end_off, entsize):
        if off + 24 > len(obj):
            break
        st_name, _st_info, _st_other, _st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", obj, off
        )
        end = strtab.find(b"\x00", st_name)
        if end < 0:
            end = len(strtab)
        name = strtab[st_name:end].decode("ascii", errors="replace")
        if name in wanted:
            found[name] = (st_value, st_size)
    missing = sorted(wanted - set(found))
    if missing:
        raise BenchError(f"missing symbols in assembled object: {', '.join(missing)}")
    return found


def advance_lcg(x: int, iterations: int) -> int:
    """Closed-form x -> (a*x + c) mod 2^64 advanced `iterations` times."""
    if iterations < 0:
        raise ValueError("iterations must be non-negative")
    # Affine transform f(x) = m*x + b (mod 2^64). Compose f after g:
    # (m1*m2, m1*b2 + b1). Exponentiation by squaring.
    rm, rb = 1, 0
    bm, bb = LCG_A, LCG_C
    n = iterations
    while n:
        if n & 1:
            rm, rb = (bm * rm) & MASK64, (bm * rb + bb) & MASK64
        bm, bb = (bm * bm) & MASK64, (bm * bb + bb) & MASK64
        n >>= 1
    return (rm * x + rb) & MASK64


def expected_compute(iterations: int) -> int:
    s0, s1, s2, s3 = (advance_lcg(seed, iterations) for seed in LCG_SEEDS)
    value = s0 ^ s1
    value = (value + s2) & MASK64
    return value ^ s3


def build_fixture(
    work_dir: Path,
    *,
    compute_iters: int,
    syscall_iters: int,
    samples: int,
    compute_warmup: int,
    syscall_warmup: int,
) -> Fixture:
    if compute_iters < 1:
        raise BenchError("--compute-iters must be >= 1")
    if syscall_iters < 1:
        raise BenchError("--syscall-iters must be >= 1")
    if samples < 1 or samples > 1000:
        raise BenchError("--samples must be in 1..1000")
    if compute_warmup < 0 or syscall_warmup < 0:
        raise BenchError("warmup counts must be >= 0")
    if compute_iters > MASK64 or syscall_iters > MASK64:
        raise BenchError("iteration counts must fit in uint64")
    as_path = shutil.which("as")
    if as_path is None:
        raise BenchError("GNU as not found in PATH (required to assemble cpu_bench.S)")

    work_dir.mkdir(parents=True, exist_ok=True)
    obj_path = work_dir / "cpu_bench.o"
    macho_path = work_dir / "cpu_bench.macho"
    code_path = work_dir / "cpu_bench.code"

    cmd = [
        as_path,
        "--64",
        f"--defsym=BENCH_COMPUTE_ITERS={compute_iters}",
        f"--defsym=BENCH_SYSCALL_ITERS={syscall_iters}",
        f"--defsym=BENCH_SAMPLES={samples}",
        f"--defsym=BENCH_COMPUTE_WARMUP={compute_warmup}",
        f"--defsym=BENCH_SYSCALL_WARMUP={syscall_warmup}",
        "-o",
        str(obj_path),
        str(ASM_PATH),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=30)
    if proc.returncode != 0:
        raise BenchError(
            f"GNU as failed (exit {proc.returncode}): {proc.stderr.strip()}"
        )
    obj_bytes = obj_path.read_bytes()

    make_macho = load_a7_make_macho()
    code, const = make_macho.extract_sections_from_elf(
        obj_bytes,
        const_symbol="bench_code_end",
        expected_const=b"",
        source_name="cpu_bench.S",
    )
    if const:
        raise BenchError("unexpected trailing const bytes in cpu_bench.S")
    symbols = elf_symbol_offsets(
        obj_bytes,
        {
            "_start",
            "bench_compute",
            "bench_rdtsc",
            "bench_syscall_loop",
            "bench_code_end",
        },
    )
    for name in ("bench_compute", "bench_rdtsc", "bench_syscall_loop"):
        value, size = symbols[name]
        if size <= 0 or value + size > len(code):
            raise BenchError(f"symbol {name} out of range: offset={value} size={size}")
    if symbols["bench_code_end"][0] != len(code):
        raise BenchError(
            f"bench_code_end offset {symbols['bench_code_end'][0]} != code size {len(code)}"
        )
    if symbols["_start"][0] != 0:
        raise BenchError(
            f"A7 Mach-O wrapper enters at __text+0, but _start is at +{symbols['_start'][0]}"
        )

    macho = make_macho.build_macho(code, b"")
    if macho[:4] != b"\xcf\xfa\xed\xfe":  # MH_MAGIC_64 little-endian
        raise BenchError("generated fixture is not MH_MAGIC_64")
    if macho[-len(code) :] != code:
        raise BenchError("Mach-O payload does not end with the exact extracted code bytes")
    code_path.write_bytes(code)
    macho_path.write_bytes(macho)
    if macho_path.read_bytes() != macho:
        raise BenchError("Mach-O read-back mismatch")
    return Fixture(
        work_dir=work_dir,
        obj_path=obj_path,
        macho_path=macho_path,
        code_path=code_path,
        code=code,
        symbols=symbols,
    )


def _macho_name(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")


def parse_macho64(buf: bytes) -> dict[str, Any]:
    """Parse the subset of Mach-O 64 load commands needed by this benchmark."""
    if len(buf) < 32 or buf[:4] != b"\xcf\xfa\xed\xfe":
        raise BenchError("not a little-endian MH_MAGIC_64 Mach-O")
    (
        magic,
        cputype,
        cpusubtype,
        filetype,
        ncmds,
        sizeofcmds,
        flags,
        reserved,
    ) = struct.unpack_from("<IIIIIIII", buf, 0)
    if magic != 0xFEEDFACF or 32 + sizeofcmds > len(buf):
        raise BenchError("invalid Mach-O header")
    cmds: list[dict[str, Any]] = []
    segments: list[dict[str, Any]] = []
    symtab: tuple[int, int, int, int] | None = None
    code_signature: tuple[int, int] | None = None
    entryoff: int | None = None
    dylinker: str | None = None
    saw_unixthread = False
    off = 32
    for _ in range(ncmds):
        if off + 8 > 32 + sizeofcmds:
            raise BenchError("Mach-O load command table truncated")
        cmd, cmdsize = struct.unpack_from("<II", buf, off)
        if cmdsize < 8 or (cmdsize & 7) != 0 or off + cmdsize > 32 + sizeofcmds:
            raise BenchError(f"invalid Mach-O load command at {off:#x}")
        entry: dict[str, Any] = {"cmd": cmd, "off": off, "cmdsize": cmdsize}
        if cmd == 0x19:  # LC_SEGMENT_64
            if cmdsize < 72:
                raise BenchError("short LC_SEGMENT_64")
            segname = _macho_name(buf[off + 8 : off + 24])
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", buf, off + 24)
            maxprot, initprot = struct.unpack_from("<II", buf, off + 56)
            nsects = struct.unpack_from("<I", buf, off + 64)[0]
            if 72 + nsects * 80 > cmdsize:
                raise BenchError("LC_SEGMENT_64 sections exceed command size")
            sections: list[dict[str, Any]] = []
            for si in range(nsects):
                so = off + 72 + si * 80
                sectname = _macho_name(buf[so : so + 16])
                sec_seg = _macho_name(buf[so + 16 : so + 32])
                addr, size = struct.unpack_from("<QQ", buf, so + 32)
                sec_offset = struct.unpack_from("<I", buf, so + 48)[0]
                sections.append(
                    {
                        "sectname": sectname,
                        "segname": sec_seg,
                        "addr": addr,
                        "size": size,
                        "offset": sec_offset,
                    }
                )
            seg = {
                "cmd_off": off,
                "segname": segname,
                "vmaddr": vmaddr,
                "vmsize": vmsize,
                "fileoff": fileoff,
                "filesize": filesize,
                "maxprot": maxprot,
                "initprot": initprot,
                "sections": sections,
            }
            segments.append(seg)
            entry["segment"] = seg
        elif cmd == 0x80000028:  # LC_MAIN
            if cmdsize < 24:
                raise BenchError("short LC_MAIN")
            entryoff = struct.unpack_from("<Q", buf, off + 8)[0]
            entry["entryoff"] = entryoff
        elif cmd == 0x5:  # LC_UNIXTHREAD
            saw_unixthread = True
        elif cmd == 0x0E:  # LC_LOAD_DYLINKER
            if cmdsize < 12:
                raise BenchError("short LC_LOAD_DYLINKER")
            name_off = struct.unpack_from("<I", buf, off + 8)[0]
            if name_off >= cmdsize:
                raise BenchError("LC_LOAD_DYLINKER name offset out of range")
            dylinker = _macho_name(buf[off + name_off : off + cmdsize])
            entry["path"] = dylinker
        elif cmd == 0x2:  # LC_SYMTAB
            if cmdsize < 24:
                raise BenchError("short LC_SYMTAB")
            symtab = struct.unpack_from("<IIII", buf, off + 8)
            entry["symtab"] = symtab
        elif cmd == 0x1D:  # LC_CODE_SIGNATURE
            if cmdsize < 16:
                raise BenchError("short LC_CODE_SIGNATURE")
            code_signature = struct.unpack_from("<II", buf, off + 8)
            entry["signature"] = code_signature
        cmds.append(entry)
        off += cmdsize
    return {
        "filetype": filetype,
        "cmds": cmds,
        "segments": segments,
        "symtab": symtab,
        "code_signature": code_signature,
        "entryoff": entryoff,
        "dylinker": dylinker,
        "saw_unixthread": saw_unixthread,
    }


def macho_symbols(buf: bytes, info: dict[str, Any]) -> dict[str, tuple[int, int, int]]:
    if info["symtab"] is None:
        return {}
    symoff, nsyms, stroff, strsize = info["symtab"]
    if stroff + strsize > len(buf):
        raise BenchError("Mach-O symbol string table out of bounds")
    strtab = buf[stroff : stroff + strsize]
    out: dict[str, tuple[int, int, int]] = {}
    for index in range(nsyms):
        off = symoff + index * 16
        if off + 16 > len(buf):
            raise BenchError("Mach-O symbol table out of bounds")
        strx, n_type, n_sect, n_desc, n_value = struct.unpack_from("<IBBHQ", buf, off)
        if strx >= len(strtab):
            continue
        end = strtab.find(b"\x00", strx)
        if end < 0:
            end = len(strtab)
        name = strtab[strx:end].decode("ascii", errors="replace")
        out[name] = (n_value, n_type, n_sect)
    return out


def macho_text_slice(
    buf: bytes, wanted: dict[str, str | None]
) -> tuple[bytes, dict[str, int]]:
    info = parse_macho64(buf)
    symbols = macho_symbols(buf, info)
    text_sec = None
    for seg in info["segments"]:
        for sec in seg["sections"]:
            if sec["segname"] == "__TEXT" and sec["sectname"] == "__text":
                text_sec = sec
                break
        if text_sec is not None:
            break
    if text_sec is None:
        raise BenchError("Mach-O has no __TEXT,__text section")
    start = text_sec["offset"]
    end = start + text_sec["size"]
    if end > len(buf):
        raise BenchError("__TEXT,__text exceeds Mach-O file")
    text = buf[start:end]
    offsets: dict[str, int] = {}
    for symbol, alias in wanted.items():
        if symbol not in symbols:
            raise BenchError(f"missing Mach-O symbol {symbol}")
        value = symbols[symbol][0]
        offset = value - text_sec["addr"]
        if offset < 0 or offset >= len(text):
            raise BenchError(f"Mach-O symbol {symbol} outside __text: {offset:#x}")
        offsets[alias or symbol] = offset
    return text, offsets


def patch_dynamic_macho(raw: bytes) -> bytes:
    """Page-align segments for Cider's B2 loader and refresh ad-hoc page hashes."""
    info = parse_macho64(raw)
    if info["filetype"] != 2:
        raise BenchError("dynamic fixture is not MH_EXECUTE")
    if info["dylinker"] != "/usr/lib/dyld":
        raise BenchError(f"unexpected LC_LOAD_DYLINKER: {info['dylinker']!r}")
    if info["entryoff"] is None:
        raise BenchError("dynamic fixture has no LC_MAIN")
    if info["saw_unixthread"]:
        raise BenchError("dynamic fixture unexpectedly has LC_UNIXTHREAD")
    if info["code_signature"] is None:
        raise BenchError("dynamic fixture is not ad-hoc signed (no LC_CODE_SIGNATURE)")

    buf = bytearray(raw)
    segments_sorted = sorted(info["segments"], key=lambda s: s["vmaddr"])
    for index, seg in enumerate(segments_sorted):
        if seg["fileoff"] % MACHO_PAGE_SIZE != 0:
            raise BenchError(f"segment {seg['segname']} fileoff is not page aligned")
        if seg["filesize"] > seg["vmsize"]:
            raise BenchError(f"segment {seg['segname']} filesize > vmsize")
        if seg["vmsize"] % MACHO_PAGE_SIZE:
            new_size = (seg["vmsize"] + MACHO_PAGE_SIZE - 1) & ~(MACHO_PAGE_SIZE - 1)
            if (
                index + 1 < len(segments_sorted)
                and seg["vmaddr"] + new_size > segments_sorted[index + 1]["vmaddr"]
            ):
                raise BenchError(f"cannot page-align segment {seg['segname']}")
            struct.pack_into("<Q", buf, seg["cmd_off"] + 32, new_size)
            seg["vmsize"] = new_size

    header_seg = next(
        (s for s in info["segments"] if s["fileoff"] == 0 and s["filesize"] > 0), None
    )
    if header_seg is None:
        raise BenchError("dynamic fixture has no header segment")
    entry_addr = header_seg["vmaddr"] + info["entryoff"]
    if not any(
        seg["vmaddr"] <= entry_addr < seg["vmaddr"] + seg["vmsize"]
        and (seg["initprot"] & 4) != 0
        for seg in info["segments"]
    ):
        raise BenchError("LC_MAIN entry is not inside an executable segment")

    dataoff, datasize = info["code_signature"]
    if dataoff + datasize > len(buf):
        raise BenchError("LC_CODE_SIGNATURE out of bounds")
    sig = bytes(buf[dataoff : dataoff + datasize])
    magic, length, count = struct.unpack_from(">III", sig, 0)
    if magic != 0xFADE0CC0 or length > len(sig):
        raise BenchError("invalid embedded CodeSignature superblob")
    refreshed = 0
    for index in range(count):
        if 12 + (index + 1) * 8 > len(sig):
            raise BenchError("truncated CodeSignature index")
        blob_type, blob_off = struct.unpack_from(">II", sig, 12 + index * 8)
        if blob_type != 0:
            continue
        if blob_off + 8 > len(sig):
            raise BenchError("CodeDirectory offset out of bounds")
        cd_magic, cd_len = struct.unpack_from(">II", sig, blob_off)
        if cd_magic != 0xFADE0C02 or cd_len < 44 or blob_off + cd_len > len(sig):
            raise BenchError("invalid CodeDirectory")
        (
            _magic,
            _len,
            _version,
            _flags,
            hash_offset,
            _ident_offset,
            _n_special,
            n_code,
            code_limit,
            hash_size,
            hash_type,
            _platform,
            page_shift,
        ) = struct.unpack_from(">IIIIIIIIIBBBB", sig, blob_off)
        if hash_size != 32 or hash_type != 2 or page_shift <= 0:
            raise BenchError("unsupported CodeDirectory hash parameters")
        if code_limit <= 0 or code_limit > dataoff:
            raise BenchError(f"unexpected CodeDirectory codeLimit {code_limit}")
        if hash_offset + n_code * hash_size > cd_len:
            raise BenchError("CodeDirectory hash slots exceed blob")
        page = 1 << page_shift
        for page_index in range(n_code):
            start = page_index * page
            end = min(start + page, code_limit)
            digest = hashlib.sha256(bytes(buf[start:end])).digest()
            pos = dataoff + blob_off + hash_offset + page_index * hash_size
            buf[pos : pos + hash_size] = digest
        refreshed += 1
    if refreshed == 0:
        raise BenchError("CodeSignature has no CodeDirectory")
    return bytes(buf)


def _run_tool(cmd: list[str], *, label: str, timeout: float = 120.0) -> None:
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, check=False, timeout=timeout
        )
    except subprocess.TimeoutExpired as exc:
        raise BenchError(f"{label} timed out: {' '.join(cmd)}") from exc
    if proc.returncode != 0:
        raise BenchError(
            f"{label} failed (exit {proc.returncode}):\n"
            f"command: {' '.join(cmd)}\n"
            f"stderr:\n{proc.stderr.strip()[:4096]}"
        )


def build_production_fixture(
    work_dir: Path,
    *,
    compute_iters: int,
    syscall_iters: int,
    samples: int,
    compute_warmup: int,
    syscall_warmup: int,
    clang: str,
    sdk: Path,
    target: str,
) -> Fixture:
    if compute_iters < 1:
        raise BenchError("--compute-iters must be >= 1")
    if syscall_iters < 1:
        raise BenchError("--syscall-iters must be >= 1")
    if samples < 1 or samples > 1000:
        raise BenchError("--samples must be in 1..1000")
    if compute_warmup < 0 or syscall_warmup < 0:
        raise BenchError("warmup counts must be >= 0")
    if compute_iters > MASK64 or syscall_iters > MASK64:
        raise BenchError("iteration counts must fit in uint64")
    clang_path = clang if Path(clang).is_file() else shutil.which(clang)
    if not clang_path:
        raise BenchError(f"clang not found: {clang}")
    sdk = Path(sdk)
    if not (sdk / "usr/lib/libSystem.B.tbd").is_file():
        raise BenchError(f"macOS SDK not found or incomplete: {sdk}")
    if not PROD_CORE_S.is_file() or not PROD_DRIVER_C.is_file():
        raise BenchError("missing tests/perf/cpu_bench_prod_core.S or cpu_bench_prod.c")

    work_dir.mkdir(parents=True, exist_ok=True)
    core_obj = work_dir / "cpu_bench_prod_core.o"
    driver_obj = work_dir / "cpu_bench_prod.o"
    raw_path = work_dir / "cpu_bench_prod.raw.macho"
    macho_path = work_dir / "cpu_bench_prod.macho"
    code_path = work_dir / "cpu_bench_prod.code"

    _run_tool(
        [
            clang_path,
            "-target",
            target,
            "-isysroot",
            str(sdk),
            "-c",
            str(PROD_CORE_S),
            "-o",
            str(core_obj),
        ],
        label="clang (production core)",
    )
    _run_tool(
        [
            clang_path,
            "-target",
            target,
            "-isysroot",
            str(sdk),
            "-O2",
            "-fno-stack-protector",
            "-fno-builtin",
            f"-DBENCH_COMPUTE_ITERS={compute_iters}ULL",
            f"-DBENCH_SYSCALL_ITERS={syscall_iters}ULL",
            f"-DBENCH_SAMPLES={samples}",
            f"-DBENCH_COMPUTE_WARMUP={compute_warmup}ULL",
            f"-DBENCH_SYSCALL_WARMUP={syscall_warmup}ULL",
            "-c",
            str(PROD_DRIVER_C),
            "-o",
            str(driver_obj),
        ],
        label="clang (production driver)",
    )
    _run_tool(
        [
            clang_path,
            "-target",
            target,
            "-isysroot",
            str(sdk),
            "-fuse-ld=lld",
            "-Wl,-adhoc_codesign",
            str(driver_obj),
            str(core_obj),
            "-o",
            str(raw_path),
        ],
        label="ld64.lld (production link + ad-hoc sign)",
    )
    patched = patch_dynamic_macho(raw_path.read_bytes())
    macho_path.write_bytes(patched)

    text, offsets = macho_text_slice(
        patched,
        {
            "_bench_compute": "bench_compute",
            "_bench_compute_end": "bench_compute_end",
            "_bench_rdtsc": "bench_rdtsc",
        },
    )
    compute_off = offsets["bench_compute"]
    compute_end = offsets["bench_compute_end"]
    rdtsc_off = offsets["bench_rdtsc"]
    if compute_end <= compute_off:
        raise BenchError("production bench_compute symbols out of order")
    if text[compute_off : compute_off + 4] != b"\xf3\x0f\x1e\xfa":
        raise BenchError("production bench_compute lacks endbr64")
    if text[compute_end - 1] != 0xC3:
        raise BenchError("production bench_compute does not end with ret")

    core_text, core_offsets = macho_text_slice(
        core_obj.read_bytes(),
        {
            "_bench_compute": "bench_compute",
            "_bench_compute_end": "bench_compute_end",
            "_bench_rdtsc": "bench_rdtsc",
        },
    )
    core_slice = core_text[
        core_offsets["bench_compute"] : core_offsets["bench_compute_end"]
    ]
    final_slice = text[compute_off:compute_end]
    if core_slice != final_slice:
        raise BenchError("linked bench_compute bytes differ from the assembled core object")
    code_path.write_bytes(text)
    return Fixture(
        work_dir=work_dir,
        obj_path=core_obj,
        macho_path=macho_path,
        code_path=code_path,
        code=text,
        symbols={
            "bench_compute": (compute_off, compute_end - compute_off),
            "bench_rdtsc": (rdtsc_off, 0),
        },
        kind="production-dylib",
    )


def prepare_production_session(
    work_dir: Path, rootfs: Path, fixture: Fixture
) -> dict[str, Any]:
    rootfs = Path(rootfs).resolve()
    if not rootfs.is_dir():
        raise BenchError(f"rootfs not found: {rootfs}")
    dyld_src = (rootfs / "usr/lib/dyld").resolve()
    if not dyld_src.is_file():
        raise BenchError(f"rootfs has no /usr/lib/dyld: {rootfs}")
    cache_link = rootfs / "System/Library/dyld"
    if not cache_link.exists() and not cache_link.is_symlink():
        raise BenchError(f"rootfs has no /System/Library/dyld: {rootfs}")
    cache_dir = cache_link.resolve()
    if not cache_dir.is_dir():
        raise BenchError(f"rootfs shared-cache directory missing: {cache_link}")
    for label, source in (("dyld", dyld_src), ("shared cache", cache_dir)):
        try:
            source.relative_to(rootfs)
        except ValueError as exc:
            raise BenchError(
                f"{label} resolves outside rootfs {rootfs}: {source}"
            ) from exc
    if not (
        (cache_dir / "dyld_shared_cache_x86_64h").is_file()
        or (cache_dir / "dyld_shared_cache_x86_64").is_file()
    ):
        raise BenchError(f"no x86_64 dyld shared cache in {cache_dir}")

    work_dir = work_dir.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    session_dir = Path(tempfile.mkdtemp(prefix="cider-", dir=str(work_dir)))
    os.chmod(session_dir, 0o700)
    root_dir = session_dir / "root"
    for rel in (
        "root/usr/lib",
        "root/System/Library",
        "root/System/Cryptexes/OS/System/Library/dyld",
        "root/private/tmp/cpucbench",
    ):
        (session_dir / rel).mkdir(parents=True, exist_ok=True)
    for sub in (".ikernel-shm", "logs", "sockets"):
        path = session_dir / sub
        path.mkdir(mode=0o700)
        os.chmod(path, 0o700)
    dyld_target = root_dir / "usr/lib/dyld"
    dyld_target.touch()
    cache_target = root_dir / "System/Cryptexes/OS/System/Library/dyld"
    cache_target.mkdir(parents=True, exist_ok=True)
    link = root_dir / "System/Library/dyld"
    if link.is_symlink() or link.exists():
        link.unlink()
    os.symlink("../../System/Cryptexes/OS/System/Library/dyld", link)
    guest_path = "/private/tmp/cpucbench/cpu_bench.macho"
    fixture_target = root_dir / "private/tmp/cpucbench/cpu_bench.macho"
    shutil.copyfile(fixture.macho_path, fixture_target)
    os.chmod(fixture_target, 0o644)
    return {
        "session_dir": session_dir,
        "root_dir": root_dir,
        "guest_path": guest_path,
        "dyld_src": dyld_src,
        "cache_dir": cache_dir,
        "rootfs": rootfs,
    }


def production_bwrap_argv(
    bwrap: str | None,
    runner: str,
    runner_args: list[str],
    session: dict[str, Any],
) -> list[str]:
    bwrap_path = bwrap if bwrap and Path(bwrap).is_file() else shutil.which(bwrap or "bwrap")
    if not bwrap_path:
        raise BenchError("bwrap not found (required for production private root namespace)")
    runner_abs = Path(runner).resolve()
    if not runner_abs.is_file():
        raise BenchError(f"runner not found: {runner}")
    if not Path("/etc/ld.so.cache").is_file():
        raise BenchError("host /etc/ld.so.cache is missing")
    cmd = [
        bwrap_path,
        "--die-with-parent",
        "--unshare-all",
        "--ro-bind",
        "/usr",
        "/usr",
    ]
    for host_dir in ("/lib", "/lib64"):
        if Path(host_dir).exists():
            cmd += ["--ro-bind", host_dir, host_dir]
    cmd += [
        "--ro-bind",
        "/etc/ld.so.cache",
        "/etc/ld.so.cache",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--ro-bind",
        str(runner_abs),
        "/cider",
        "--bind",
        str(session["session_dir"]),
        str(session["session_dir"]),
        "--ro-bind",
        str(session["dyld_src"]),
        str(session["root_dir"] / "usr/lib/dyld"),
        "--ro-bind",
        str(session["cache_dir"]),
        str(session["root_dir"] / "System/Cryptexes/OS/System/Library/dyld"),
        "/cider",
        *runner_args,
        "--session-dir",
        str(session["session_dir"]),
        session["guest_path"],
    ]
    return cmd


# ---------------------------------------------------------------------------
# Host-native same-machine-code probe (run in a child to isolate W^X failures).
# ---------------------------------------------------------------------------


def host_probe_main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Internal host CPU probe")
    parser.add_argument("--code-file", required=True)
    parser.add_argument("--compute-offset", type=int, required=True)
    parser.add_argument("--rdtsc-offset", type=int, required=True)
    parser.add_argument("--compute-iters", type=int, required=True)
    parser.add_argument("--samples", type=int, required=True)
    parser.add_argument("--calibrate-ms", type=float, default=100.0)
    parser.add_argument("--calibrate", action="store_true")
    args = parser.parse_args(argv)

    try:
        code = Path(args.code_file).read_bytes()
        if not (0 <= args.compute_offset < len(code)):
            raise BenchError("compute offset out of range")
        if not (0 <= args.rdtsc_offset < len(code)):
            raise BenchError("rdtsc offset out of range")
        mem = mmap.mmap(
            -1,
            len(code),
            flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS,
            prot=mmap.PROT_READ | mmap.PROT_WRITE,
        )
        buffer = None
        compute = None
        rdtsc = None
        try:
            mem[0 : len(code)] = code
            buffer = (ctypes.c_ubyte * len(code)).from_buffer(mem)
            base = ctypes.addressof(buffer)
            libc = ctypes.CDLL(None, use_errno=True)
            libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
            libc.mprotect.restype = ctypes.c_int
            # Avoid RWX: write the code while RW, then switch the mapping to RX.
            if libc.mprotect(base, len(code), 5) != 0:  # PROT_READ | PROT_EXEC
                err = ctypes.get_errno()
                raise BenchError(f"host mprotect(RX) failed: errno={err}")
            compute_type = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_uint64)
            rdtsc_type = ctypes.CFUNCTYPE(ctypes.c_uint64)
            compute = compute_type(base + args.compute_offset)
            rdtsc = rdtsc_type(base + args.rdtsc_offset)
            # Keep explicit references so mmap.close() below is safe only after
            # the exported buffer/function pointers are dropped.

            expected = expected_compute(args.compute_iters)
            # Sanity-check leaf entry/exit and a warmup call before timing.
            zero = int(compute(0))
            if zero != expected_compute(0):
                raise BenchError(
                    f"host compute(0) mismatch: got 0x{zero:016x}, "
                    f"expected 0x{expected_compute(0):016x}"
                )
            warmup_n = min(args.compute_iters, 200_000)
            warmup = int(compute(warmup_n))
            warmup_expected = expected_compute(warmup_n)
            if warmup != warmup_expected:
                raise BenchError(
                    f"host compute({warmup_n}) mismatch: got 0x{warmup:016x}, "
                    f"expected 0x{warmup_expected:016x}"
                )

            calibration: list[float] = []
            if args.calibrate:
                for _ in range(2):
                    t0 = time.perf_counter_ns()
                    c0 = int(rdtsc())
                    time.sleep(max(args.calibrate_ms, 0.0) / 1000.0)
                    c1 = int(rdtsc())
                    t1 = time.perf_counter_ns()
                    dt = t1 - t0
                    if dt <= 0:
                        raise BenchError("invalid TSC calibration interval")
                    calibration.append(((c1 - c0) & MASK64) * 1e9 / dt)

            ns_samples: list[int] = []
            results: list[int] = []
            for _ in range(args.samples):
                start = time.perf_counter_ns()
                result = int(compute(args.compute_iters))
                stop = time.perf_counter_ns()
                if result != expected:
                    raise BenchError(
                        f"host compute mismatch: got 0x{result:016x}, "
                        f"expected 0x{expected:016x}"
                    )
                ns_samples.append(stop - start)
                results.append(result)

            payload = {
                "ok": True,
                "host_compute_ns": ns_samples,
                "host_compute_results": [f"0x{r:016x}" for r in results],
                "expected_compute_result": f"0x{expected:016x}",
                "tsc_calibration_hz": calibration,
                "tsc_hz": statistics.median(calibration) if calibration else None,
            }
            json.dump(payload, sys.stdout, sort_keys=True)
            sys.stdout.write("\n")
            sys.stdout.flush()
            return 0
        finally:
            compute = None
            rdtsc = None
            buffer = None
            mem.close()
    except Exception as exc:  # noqa: BLE001 - child reports concise error to parent
        print(f"host-probe: {exc}", file=sys.stderr)
        return 2


def run_host_probe(
    fixture: Fixture,
    *,
    compute_iters: int,
    samples: int,
    calibrate: bool,
    calibrate_ms: float,
    timeout: float,
    preexec_fn: Any = None,
) -> dict[str, Any]:
    cmd = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--host-probe",
        "--code-file",
        str(fixture.code_path),
        "--compute-offset",
        str(fixture.symbols["bench_compute"][0]),
        "--rdtsc-offset",
        str(fixture.symbols["bench_rdtsc"][0]),
        "--compute-iters",
        str(compute_iters),
        "--samples",
        str(samples),
        "--calibrate-ms",
        str(calibrate_ms),
    ]
    if calibrate:
        cmd.append("--calibrate")
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
        preexec_fn=preexec_fn,
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or "unknown error"
        raise BenchError(f"host probe failed (exit {proc.returncode}): {detail}")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise BenchError(f"host probe returned invalid JSON: {exc}") from exc


# ---------------------------------------------------------------------------
# Guest execution and result validation.
# ---------------------------------------------------------------------------


def runner_argv(
    runner: str,
    runner_args: list[str],
    *,
    root: str | None,
    empty_root: Path | None,
    macho_path: Path,
) -> list[str]:
    argv = [runner]
    argv.extend(runner_args)
    if root is not None:
        argv.extend(["--root", root])
    elif empty_root is not None:
        argv.extend(["--root", str(empty_root)])
    argv.append(str(macho_path))
    return argv


def run_guest(
    cmd: list[str], *, timeout: float, preexec_fn: Any = None
) -> tuple[int, bytes, bytes]:
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=timeout,
            preexec_fn=preexec_fn,
        )
    except subprocess.TimeoutExpired as exc:
        raise BenchError(f"runner timed out after {timeout}s: {' '.join(cmd)}") from exc
    return proc.returncode, proc.stdout, proc.stderr


def parse_guest_output(
    raw: bytes,
    *,
    compute_iters: int,
    syscall_iters: int,
    samples: int,
    expected_result: int,
) -> dict[str, Any]:
    expected_len = HEADER_SIZE + SAMPLE_SIZE * samples
    if len(raw) != expected_len:
        raise BenchError(
            f"unexpected guest stdout length {len(raw)} (expected {expected_len}); "
            f"prefix hex={raw[:64].hex()}"
        )
    (
        magic,
        version,
        sample_count,
        got_compute_iters,
        got_syscall_iters,
        first_pid,
        status,
        reserved,
        reserved2,
        reserved3,
    ) = struct.unpack_from(HEADER_FORMAT, raw, 0)
    if magic != MAGIC:
        raise BenchError(f"bad guest magic: {magic!r}")
    if version != VERSION:
        raise BenchError(f"unsupported guest result version: {version}")
    if sample_count != samples:
        raise BenchError(
            f"guest sample_count {sample_count} != requested {samples}"
        )
    if got_compute_iters != compute_iters:
        raise BenchError(
            f"guest compute_iters {got_compute_iters} != requested {compute_iters}"
        )
    if got_syscall_iters != syscall_iters:
        raise BenchError(
            f"guest syscall_iters {got_syscall_iters} != requested {syscall_iters}"
        )
    if first_pid == 0:
        raise BenchError("guest first_pid is zero")
    if status != 0 or reserved != 0 or reserved2 != 0 or reserved3 != 0:
        raise BenchError(
            f"guest header status/reserved not zero: status={status} "
            f"reserved={reserved},{reserved2},{reserved3}"
        )

    compute_tsc: list[int] = []
    compute_results: list[int] = []
    syscall_tsc: list[int] = []
    for index in range(samples):
        offset = HEADER_SIZE + index * SAMPLE_SIZE
        c_tsc, c_result, s_tsc = struct.unpack_from(SAMPLE_FORMAT, raw, offset)
        if c_tsc <= 0:
            raise BenchError(f"compute sample {index} has non-positive TSC delta")
        if s_tsc <= 0:
            raise BenchError(f"syscall sample {index} has non-positive TSC delta")
        if c_result != expected_result:
            raise BenchError(
                f"compute result mismatch at sample {index}: got 0x{c_result:016x}, "
                f"expected 0x{expected_result:016x}"
            )
        compute_tsc.append(c_tsc)
        compute_results.append(c_result)
        syscall_tsc.append(s_tsc)
    return {
        "first_pid": first_pid,
        "status": status,
        "compute_tsc": compute_tsc,
        "compute_results": compute_results,
        "syscall_tsc": syscall_tsc,
    }


def summarize(values: list[float]) -> dict[str, float]:
    return {
        "min": min(values),
        "median": statistics.median(values),
        "mean": statistics.fmean(values),
        "max": max(values),
    }


def affinity_preexec(cpu: int | None) -> Any:
    if cpu is None:
        return None

    def _pin() -> None:
        os.sched_setaffinity(0, {cpu})

    return _pin


def cpu_model() -> str | None:
    try:
        with open("/proc/cpuinfo", "r", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return None


def format_report(report: dict[str, Any]) -> str:
    cfg = report["config"]
    validation = report["validation"]
    guest = report["guest"]
    host = report["host_native"]
    lines = [
        "Cider x86_64 CPU microbenchmark (in-guest RDTSC; startup excluded)",
        f"runner: {report['runner']}",
        f"fixture: {report['fixture']}",
        f"config: compute_iters={cfg['compute_iters']} syscall_iters={cfg['syscall_iters']} "
        f"samples={cfg['samples']}",
        f"compute result: expected={validation['expected_compute_result']} "
        f"guest={len(guest['compute_results'])}x match "
        f"host={'match' if host.get('available') and host.get('results_ok') else 'unavailable/failed'}",
        f"getpid validation: first_pid={validation['guest_first_pid']} "
        "all calls CF=0 and equal PID",
    ]
    tsc_hz = report.get("tsc_hz")
    if tsc_hz:
        lines.append(
            f"host TSC calibration: {tsc_hz:.0f} Hz "
            f"({tsc_hz / 1e9:.4f} GHz, unprivileged host probe)"
        )
    compute = guest["compute"]
    lines.append(
        f"guest pure compute: median {compute['tsc_per_iter']['median']:.3f} TSC/iter"
        + (
            f", {compute['ns_per_iter']['median']:.3f} ns/iter"
            if compute.get("ns_per_iter")
            else ""
        )
        + f" (min {compute['tsc_per_iter']['min']:.3f}, max {compute['tsc_per_iter']['max']:.3f} TSC/iter)"
    )
    syscall = guest["syscall"]
    lines.append(
        f"guest Darwin getpid: median {syscall['tsc_per_call']['median']:.1f} TSC/call"
        + (
            f", {syscall['ns_per_call']['median']:.1f} ns/call"
            if syscall.get("ns_per_call")
            else ""
        )
        + f" (min {syscall['tsc_per_call']['min']:.1f}, max {syscall['tsc_per_call']['max']:.1f} TSC/call)"
    )
    if host.get("available"):
        lines.append(
            "host-native same-code compute: median "
            f"{host['ns_per_iter']['median']:.3f} ns/iter "
            f"(min {host['ns_per_iter']['min']:.3f}, max {host['ns_per_iter']['max']:.3f} ns/iter)"
        )
        ratio = report.get("ratios", {}).get("guest_compute_to_host_compute")
        ratio_min = report.get("ratios", {}).get("guest_compute_to_host_compute_min")
        if ratio is not None:
            text = f"guest/host pure-compute ratio (median): {ratio:.3f}x"
            if ratio_min is not None:
                text += f", min: {ratio_min:.3f}x"
            lines.append(text)
            lines.append(
                "note: host-native and guest samples are sequential; shared-host "
                "frequency/load noise can inflate the median but the min ratio "
                "isolates same-code execution parity."
            )
    if report.get("cpu_affinity") is not None:
        lines.append(f"CPU affinity: pinned to logical CPU {report['cpu_affinity']}")
    if report.get("ratios", {}).get("syscall_to_guest_compute") is not None:
        lines.append(
            "Darwin getpid / guest compute per-op ratio: "
            f"{report['ratios']['syscall_to_guest_compute']:.1f}x"
        )
    if report.get("warnings"):
        for warning in report["warnings"]:
            lines.append(f"warning: {warning}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] == "--host-probe":
        return host_probe_main(argv[1:])

    parser = argparse.ArgumentParser(
        description=(
            "Build and run the x86_64 Cider CPU benchmark; compare pure compute "
            "(identical machine code on host + guest) with Darwin getpid cost, "
            "excluding process startup. Legacy mode runs a static Mach-O; "
            "--production builds an ad-hoc-signed dyld executable and runs the "
            "upstream production runner in a private bwrap session namespace."
        ),
        epilog=(
            "Examples:\n"
            "  legacy built runner: python3 tests/perf/cpu_bench.py "
            "--runner build/ports/runner/cider --empty-root --work-dir /tmp/cider-cpu-bench\n"
            "  production runner:   python3 tests/perf/cpu_bench.py "
            "--runner /tmp/cider-ports-build/upstream/cider --production "
            "--rootfs /tmp/mnt/fullroot --cpu 4 --json"
        ),
    )
    parser.add_argument("--runner", required=True, help="path to a built Cider runner")
    parser.add_argument(
        "--runner-arg",
        action="append",
        default=[],
        metavar="ARG",
        help="extra runner argument placed before the Mach-O path (repeatable)",
    )
    parser.add_argument(
        "--root",
        metavar="DIR",
        help="pass --root DIR to the runner (this script never writes it)",
    )
    parser.add_argument(
        "--empty-root",
        action="store_true",
        help=(
            "create a private empty root directory under the work directory and "
            "pass --root to it (selects legacy Phase1B DarwinBridge without firmware)"
        ),
    )
    parser.add_argument(
        "--production",
        action="store_true",
        help=(
            "measure the upstream production runner: build an ad-hoc-signed "
            "dyld x86_64 Mach-O with the SDK and run it in a private bwrap "
            "session namespace with read-only dyld/shared-cache mounts"
        ),
    )
    parser.add_argument(
        "--rootfs",
        default=str(DEFAULT_ROOTFS),
        metavar="DIR",
        help=(
            "read-only source rootfs for --production dyld/shared cache "
            f"(default: {DEFAULT_ROOTFS})"
        ),
    )
    parser.add_argument(
        "--sdk",
        default=None,
        metavar="DIR",
        help=(
            "macOS SDK isysroot for --production "
            "(default: <rootfs>/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk)"
        ),
    )
    parser.add_argument(
        "--clang",
        default=None,
        metavar="PATH",
        help="host clang capable of -target x86_64-apple-macos (default: clang in PATH)",
    )
    parser.add_argument(
        "--bwrap",
        default=None,
        metavar="PATH",
        help="bubblewrap executable for --production (default: bwrap in PATH)",
    )
    parser.add_argument(
        "--macos-target",
        default=DEFAULT_MACOS_TARGET,
        metavar="TRIPLE",
        help=f"clang target triple for --production (default: {DEFAULT_MACOS_TARGET})",
    )
    parser.add_argument(
        "--compute-iters",
        type=int,
        default=2_000_000,
        help="pure-compute LCG iterations per sample (default: 2000000)",
    )
    parser.add_argument(
        "--syscall-iters",
        type=int,
        default=5_000,
        help="Darwin getpid calls per sample (default: 5000)",
    )
    parser.add_argument(
        "--samples", type=int, default=5, help="samples per loop inside one guest run"
    )
    parser.add_argument(
        "--compute-warmup",
        type=int,
        default=None,
        help="compute warmup iterations (default: min(compute-iters, 200000))",
    )
    parser.add_argument(
        "--syscall-warmup",
        type=int,
        default=None,
        help="getpid warmup calls (default: min(syscall-iters, 32))",
    )
    parser.add_argument(
        "--work-dir",
        metavar="DIR",
        help="directory for generated assembly/Mach-O (default: new private temp dir)",
    )
    parser.add_argument(
        "--cpu",
        type=int,
        default=None,
        help=(
            "optional logical CPU to pin host probe and runner to via "
            "sched_setaffinity (unprivileged; reduces CPU-migration/frequency noise)"
        ),
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="guest runner timeout in seconds (default: 60)",
    )
    parser.add_argument(
        "--calibrate-ms",
        type=float,
        default=100.0,
        help="host TSC calibration sleep interval per round (default: 100 ms)",
    )
    parser.add_argument(
        "--no-host-baseline",
        action="store_true",
        help="skip host-native same-code compute baseline and TSC calibration",
    )
    parser.add_argument(
        "--prepare-only",
        action="store_true",
        help="only assemble/wrap the Mach-O and print its path; do not run the runner",
    )
    parser.add_argument(
        "--json", action="store_true", help="print only a JSON report to stdout"
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="show runner stdout/stderr diagnostics (banner goes to stderr)",
    )
    args = parser.parse_args(argv)

    if args.root is not None and args.empty_root:
        parser.error("--root and --empty-root are mutually exclusive")
    if args.production:
        if args.root is not None or args.empty_root:
            parser.error(
                "--production uses --rootfs with a private bwrap session; "
                "--root/--empty-root are legacy-mode options"
            )
        if args.sdk is None:
            args.sdk = str(
                Path(args.rootfs)
                / "Library/Developer/CommandLineTools/SDKs/MacOSX.sdk"
            )
        if args.clang is None:
            args.clang = shutil.which("clang") or "clang"
        if args.bwrap is None:
            args.bwrap = shutil.which("bwrap") or "bwrap"
    if args.compute_warmup is not None and args.compute_warmup < 0:
        parser.error("--compute-warmup must be >= 0")
    if args.syscall_warmup is not None and args.syscall_warmup < 0:
        parser.error("--syscall-warmup must be >= 0")
    if args.cpu is not None:
        available_cpus = os.sched_getaffinity(0)
        if args.cpu < 0 or args.cpu not in available_cpus:
            parser.error(
                f"--cpu {args.cpu} is not in this process's affinity mask "
                f"({sorted(available_cpus)})"
            )

    created_tmp = False
    if args.work_dir:
        work_dir = Path(args.work_dir)
    else:
        work_dir = Path(tempfile.mkdtemp(prefix="cider-cpu-bench-"))
        created_tmp = True

    compute_warmup = (
        args.compute_warmup
        if args.compute_warmup is not None
        else min(args.compute_iters, 200_000)
    )
    syscall_warmup = (
        args.syscall_warmup
        if args.syscall_warmup is not None
        else min(args.syscall_iters, 32)
    )

    warnings: list[str] = []
    completed = False
    try:
        if args.production:
            fixture = build_production_fixture(
                work_dir.resolve(),
                compute_iters=args.compute_iters,
                syscall_iters=args.syscall_iters,
                samples=args.samples,
                compute_warmup=compute_warmup,
                syscall_warmup=syscall_warmup,
                clang=args.clang,
                sdk=Path(args.sdk),
                target=args.macos_target,
            )
        else:
            fixture = build_fixture(
                work_dir,
                compute_iters=args.compute_iters,
                syscall_iters=args.syscall_iters,
                samples=args.samples,
                compute_warmup=compute_warmup,
                syscall_warmup=syscall_warmup,
            )
        expected = expected_compute(args.compute_iters)
        if args.prepare_only:
            payload = {
                "mode": "production-dylib-bwrap" if args.production else "legacy-static",
                "fixture": str(fixture.macho_path),
                "symbols": {
                    name: {"offset": value, "size": size}
                    for name, (value, size) in fixture.symbols.items()
                },
                "expected_compute_result": f"0x{expected:016x}",
                "config": {
                    "compute_iters": args.compute_iters,
                    "syscall_iters": args.syscall_iters,
                    "samples": args.samples,
                },
            }
            if args.production:
                payload["sdk"] = str(Path(args.sdk).resolve())
                payload["rootfs"] = str(Path(args.rootfs).resolve())
            if args.json:
                print(json.dumps(payload, indent=2, sort_keys=True))
            else:
                print(f"fixture: {fixture.macho_path}")
                print(f"expected compute result: 0x{expected:016x}")
            completed = True
            return 0

        preexec = affinity_preexec(args.cpu)
        host_before: dict[str, Any] | None = None
        host_after: dict[str, Any] | None = None
        if not args.no_host_baseline:
            try:
                host_before = run_host_probe(
                    fixture,
                    compute_iters=args.compute_iters,
                    samples=args.samples,
                    calibrate=True,
                    calibrate_ms=args.calibrate_ms,
                    timeout=min(args.timeout, 30.0),
                    preexec_fn=preexec,
                )
                host_after = run_host_probe(
                    fixture,
                    compute_iters=args.compute_iters,
                    samples=args.samples,
                    calibrate=False,
                    calibrate_ms=args.calibrate_ms,
                    timeout=min(args.timeout, 30.0),
                    preexec_fn=preexec,
                )
            except BenchError as exc:
                warnings.append(f"host-native baseline unavailable: {exc}")
                host_before = None
                host_after = None

        production_session: dict[str, Any] | None = None
        empty_root_path: Path | None = None
        if args.production:
            production_session = prepare_production_session(
                work_dir.resolve(), Path(args.rootfs), fixture
            )
            cmd = production_bwrap_argv(
                args.bwrap, args.runner, args.runner_arg, production_session
            )
        else:
            if args.empty_root:
                empty_root_path = work_dir / "empty-root"
                empty_root_path.mkdir(parents=True, exist_ok=True)
                os.chmod(empty_root_path, 0o700)
            cmd = runner_argv(
                args.runner,
                args.runner_arg,
                root=args.root,
                empty_root=empty_root_path,
                macho_path=fixture.macho_path,
            )
        returncode, stdout, stderr = run_guest(
            cmd, timeout=args.timeout, preexec_fn=preexec
        )
        if args.verbose:
            if stderr:
                sys.stderr.write(stderr.decode("utf-8", errors="replace"))
            if stdout:
                sys.stderr.write(f"guest stdout ({len(stdout)} bytes)\n")
        if returncode != 0:
            hint = ""
            if (
                not args.production
                and returncode in (70, 71)
                and args.root is None
                and not args.empty_root
            ):
                hint = (
                    "\nHint: legacy Phase1B runner needs --empty-root (or --root DIR) "
                    "to enable DarwinBridge getpid; MinimalBridge has no getpid."
                )
            stderr_text = stderr.decode("utf-8", errors="replace")
            raise BenchError(
                f"runner failed with exit code {returncode}{hint}\n"
                f"command: {' '.join(cmd)}\n"
                f"stderr:\n{stderr_text[:4096]}"
            )

        guest = parse_guest_output(
            stdout,
            compute_iters=args.compute_iters,
            syscall_iters=args.syscall_iters,
            samples=args.samples,
            expected_result=expected,
        )

        tsc_hz: float | None = None
        host_samples_ns: list[int] = []
        host_results: list[str] = []
        host_available = False
        if host_before is not None and host_after is not None:
            host_available = True
            host_samples_ns = list(host_before["host_compute_ns"]) + list(
                host_after["host_compute_ns"]
            )
            host_results = list(host_before["host_compute_results"]) + list(
                host_after["host_compute_results"]
            )
            calibration = list(host_before.get("tsc_calibration_hz") or [])
            if calibration:
                tsc_hz = statistics.median(calibration)
            if host_before.get("expected_compute_result") != f"0x{expected:016x}":
                raise BenchError("host probe expected result disagrees with driver")
            if any(result != f"0x{expected:016x}" for result in host_results):
                raise BenchError("host probe returned an unexpected compute result")
        elif args.no_host_baseline:
            warnings.append("host-native baseline disabled by --no-host-baseline")

        host_ns_per_iter = (
            summarize([value / args.compute_iters for value in host_samples_ns])
            if host_available
            else None
        )
        guest_compute_tsc_per_iter = summarize(
            [value / args.compute_iters for value in guest["compute_tsc"]]
        )
        guest_syscall_tsc_per_call = summarize(
            [value / args.syscall_iters for value in guest["syscall_tsc"]]
        )
        if tsc_hz:
            guest_compute_ns_per_iter = summarize(
                [
                    value * 1e9 / tsc_hz / args.compute_iters
                    for value in guest["compute_tsc"]
                ]
            )
            guest_syscall_ns_per_call = summarize(
                [
                    value * 1e9 / tsc_hz / args.syscall_iters
                    for value in guest["syscall_tsc"]
                ]
            )
        else:
            guest_compute_ns_per_iter = None
            guest_syscall_ns_per_call = None

        ratios: dict[str, float | None] = {
            "guest_compute_to_host_compute": None,
            "guest_compute_to_host_compute_min": None,
            "syscall_to_guest_compute": None,
        }
        if (
            host_ns_per_iter is not None
            and guest_compute_ns_per_iter is not None
            and host_ns_per_iter["median"] > 0
        ):
            ratios["guest_compute_to_host_compute"] = (
                guest_compute_ns_per_iter["median"] / host_ns_per_iter["median"]
            )
            if host_ns_per_iter["min"] > 0:
                ratios["guest_compute_to_host_compute_min"] = (
                    guest_compute_ns_per_iter["min"] / host_ns_per_iter["min"]
                )
        if (
            guest_syscall_ns_per_call is not None
            and guest_compute_ns_per_iter is not None
            and guest_compute_ns_per_iter["median"] > 0
        ):
            ratios["syscall_to_guest_compute"] = (
                guest_syscall_ns_per_call["median"]
                / guest_compute_ns_per_iter["median"]
            )

        report: dict[str, Any] = {
            "mode": "production-dylib-bwrap" if args.production else "legacy-static",
            "runner": args.runner,
            "runner_args": list(args.runner_arg),
            "root_mode": (
                "bwrap-private-session"
                if production_session is not None
                else (
                    "explicit"
                    if args.root
                    else ("private-empty" if args.empty_root else "none")
                )
            ),
            "rootfs": (
                str(production_session["rootfs"])
                if production_session is not None
                else None
            ),
            "sdk": (
                str(Path(args.sdk).resolve()) if args.production else None
            ),
            "bwrap_session": (
                str(production_session["session_dir"])
                if production_session is not None
                else None
            ),
            "fixture": str(fixture.macho_path),
            "cpu_model": cpu_model(),
            "cpu_affinity": args.cpu,
            "config": {
                "compute_iters": args.compute_iters,
                "syscall_iters": args.syscall_iters,
                "samples": args.samples,
                "compute_warmup": compute_warmup,
                "syscall_warmup": syscall_warmup,
            },
            "validation": {
                "expected_compute_result": f"0x{expected:016x}",
                "guest_compute_results": [
                    f"0x{value:016x}" for value in guest["compute_results"]
                ],
                "guest_compute_results_ok": True,
                "host_compute_results": host_results,
                "host_compute_results_ok": host_available,
                "guest_first_pid": guest["first_pid"],
                "guest_syscall_results_ok": True,
            },
            "tsc_hz": tsc_hz,
            "host_native": {
                "available": host_available,
                "results_ok": (
                    host_available
                    and all(result == f"0x{expected:016x}" for result in host_results)
                ),
                "compute_ns": host_samples_ns,
                "ns_per_iter": host_ns_per_iter,
            },
            "guest": {
                "compute_results": [
                    f"0x{value:016x}" for value in guest["compute_results"]
                ],
                "compute_tsc": guest["compute_tsc"],
                "syscall_tsc": guest["syscall_tsc"],
                "compute": {
                    "tsc_per_iter": guest_compute_tsc_per_iter,
                    "ns_per_iter": guest_compute_ns_per_iter,
                    "ns": (
                        [
                            value * 1e9 / tsc_hz
                            for value in guest["compute_tsc"]
                        ]
                        if tsc_hz
                        else None
                    ),
                },
                "syscall": {
                    "tsc_per_call": guest_syscall_tsc_per_call,
                    "ns_per_call": guest_syscall_ns_per_call,
                    "ns": (
                        [
                            value * 1e9 / tsc_hz
                            for value in guest["syscall_tsc"]
                        ]
                        if tsc_hz
                        else None
                    ),
                },
            },
            "ratios": ratios,
            "warnings": warnings,
        }
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print(format_report(report))
        completed = True
        return 0
    except BenchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        if created_tmp:
            print(f"work directory kept for inspection: {work_dir}", file=sys.stderr)
        return 1
    finally:
        if created_tmp and completed and not args.prepare_only:
            shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
