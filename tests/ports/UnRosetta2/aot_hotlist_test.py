#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise ur2p1 matching, DSC binding and optional C++ replay without firmware."""

import gzip
import hashlib
from pathlib import Path
import runpy
from struct import pack, pack_into
import subprocess
import sys
import tempfile
from unittest.mock import patch

BUILDER = Path(__file__).resolve().parents[3] / "ports/arch/arm64/aot/hotlist.py"
PAGE = 16384


def cache(root):
    main, sub = bytearray(PAGE), bytearray(2 * PAGE)
    for b, addr, uid in ((main, 0x10000, 0x11), (sub, 0x14000, 0x22)):
        b[:16] = b"dyld_v1  arm64e\0"
        b[88:104] = bytes([uid]) * 16
        pack_into("<II", b, 16, 0x238, 1)
        pack_into("<QQQII", b, 0x238, addr, len(b), 0, 5, 5)
        pack_into("<II", b, 0x138, 0x270, 1)
        pack_into("<QQQ24xII", b, 0x270, addr, len(b), 0, 5, 5)
    pack_into("<QQ", main, 0xe0, 0x10000, PAGE * 3)
    pack_into("<II", main, 0x188, 0x300, 1)
    pack_into("<16sQ32s", main, 0x300, sub[88:104], PAGE, b".01")
    pack_into("<II", main, 0x1c0, 0x400, 1)
    pack_into("<Q", main, 0x400, 0x18000)
    pack_into("<6I", sub, PAGE, 0xfeedfacf, 0x100000c, 0x80000002, 6, 2, 176)
    pack_into("<II16sQQ24xI", sub, PAGE + 32, 0x19, 152, b"__TEXT", 0x18000, PAGE, 1)
    pack_into("<16s16sQQ16xI", sub, PAGE + 104, b"__text", b"__TEXT", 0x18400, 8, 0x80000400)
    pack_into("<II16s", sub, PAGE + 184, 0x1b, 24, bytes([0x33]) * 16)
    pack_into("<II", sub, PAGE + 1024, 0x14000001, 0xd65f03c0)
    path = root / "System/Library/dyld/dyld_shared_cache_arm64e"
    path.parent.mkdir(parents=True)
    path.write_bytes(main)
    path.with_suffix(".01").write_bytes(sub)
    return path, hashlib.sha256(sub[PAGE:]).hexdigest()


def main():
    builder = runpy.run_path(str(BUILDER))
    bounded = builder["bounded"]
    ret = pack("<I", 0xd65f03c0)
    assert bounded(bytes(63 * 4) + ret)
    assert not bounded(bytes(64 * 4) + ret)
    assert not bounded(ret[:3])
    for op in (0x14000001, 0x94000001, 0x54000021, 0xb5000000, 0x37000000,
               0xd61f0020, 0xd63f0020, 0xd4000021):
        assert bounded(pack("<I", op))
    assert not bounded(pack("<III", 0x54000010, 0xd4000022, 0xd503201f))

    with tempfile.TemporaryDirectory(prefix="ur2-aot-") as tmp:
        d = Path(tmp)
        root = d / "root"
        path, digest = cache(root)
        trace = d / "p5.gz"
        with gzip.open(trace, "wt") as stream:
            stream.write("""other log noise
ur2p1 reset 1 Finder 1
ur2p1 cache 1 Finder 1 11111111-1111-1111-1111-111111111111
ur2p1 block 1 Finder 2 18400 0 aa00 16 10
ur2p1 block 1 Finder 3 18404 400000 ab00 32 100
ur2p1 sample 1 Finder 4 2 jit 18400 1
ur2p1 sample 1 Finder 5 2 jit 18404 0
ur2p1 sample 1 Finder 6 2 jit 18400 0
ur2p1 sample 1 Finder 7 2 compile 18404 0
ur2p1 reset 1 Finder 8
ur2p1 sample 1 Finder 9 2 jit 18400 0
ur2p1 block 2 Dock 1 18400 0 abcd 8 20
ur2p1 sample 2 Dock 7 3 jit 18400 0
ur2p1 block 3 Finder 1 18404 0 a00 8 5
ur2p1 block 3 Finder 2 18404 400000 a80 8 8
ur2p1 sample 3 Finder 3 4 jit 18404 0
ur2p1 block 4 Finder 1 18408 0 a00 8 5
ur2p1 sample 4 Finder 2 4 jit 18408 0
ur2p1 sample 5 Finder 1 4 jit 18404 0
ur2p1 block 5 Finder 2 18404 0 a00 8 5
ur2p1 sample 5 Finder 0 4 jit
ur2p1 block 6 Finder 1 18400 0 a00 8 5
ur2p1 sample 6 Finder 2 4 jit 18400 8
ur2p1 fork 7 Finder 3 1
ur2p1 sample 7 Finder 4 4 jit 18400 0
""")

        def build(*args, ok=True):
            p = subprocess.run([sys.executable, "-B", BUILDER, "--dsc", path, "--report", *args],
                               capture_output=True, text=True, timeout=10)
            assert (p.returncode == 0) == ok, (p.stdout, p.stderr)
            if not ok:
                assert not p.stdout
            return p

        p = build(trace)
        header = f"ur2-aot-v1 {'11' * 16} 10000 "
        rows = [f"18400 0 0 400 {'33' * 16} {digest}",
                f"18404 400000 0 404 {'33' * 16} {digest}"]
        assert p.stdout.splitlines() == [header + "2", *rows]
        dsc = builder["Cache"](path)
        keys = [((0x18400, 0), ()), ((0x18404, 0x400000), ()), ((0x18404, 0), ())]
        with patch.object(hashlib, "sha256", wraps=hashlib.sha256) as sha:
            selected = list(dsc.select(keys, 2, require_bound=True))
            assert [row for row, _, _ in selected] == rows and sha.call_count == 1
        # Skipping an out-of-section PC must refill in rank order and
        # leave the first candidate beyond the quota untouched.
        stream = iter([((0x18408, 0), ()), *keys])
        assert list(dsc.select(stream, 2, require_bound=True)) == selected
        assert next(stream) == keys[-1]
        assert p.stderr.splitlines()[1:] == ["18400 0 3 2 1 30 16", "18404 400000 1 1 1 100 32"]
        if len(sys.argv) == 2:
            manifest = d / "list"
            manifest.write_text(p.stdout)
            subprocess.run([sys.argv[1], root, manifest], check=True, timeout=10)
        assert build("--name", "Finder", "--limit", "1", "--rank", "compile",
                     trace).stdout.splitlines() == [header + "1", rows[1]]
        assert "18400 0 2 1 1 10 16" in build("--name", "Finder", trace).stderr
        # No JIT samples. The two FPCRs are independent. Blocks seen before
        # the window remain ineligible after an eviction or reordered log.
        cold = d / "cold"
        cold.write_text("""ur2p1 block 1 Finder 8 18400 0 aa00 16 220
ur2p1 block 1 Finder 3 18400 0 ab00 16 15
ur2p1 block 1 Finder 4 18404 400000 ab10 32 5
ur2p1 block 1 Finder 5 18404 0 ab20 32 10
ur2p1 reset 1 Finder 6
ur2p1 block 1 Finder 7 18404 400000 ab30 32 700
ur2p1 block 1 Finder 9 18400 400000 ab40 32 800
ur2p1 block 2 Finder 5 18400 0 ab50 16 999
ur2p1 block 1 Finder 4 18408 0 ab60 16 999
ur2p1 block 1 Finder 4 18402 0 ab70 16 999
""")
        window = ("--first-compile-pid", "1", "--start-us", "4", "--end-us", "9")
        p = build(*window, cold)
        assert p.stdout.splitlines() == [header + "2", rows[1].replace("400000", "0", 1), rows[1]]
        assert p.stderr.splitlines()[1:] == ["18404 0 5 10 32", "18404 400000 4 5 32"]
        assert build(*window, "--limit", "1", cold).stdout.splitlines()[0] == header + "1"
        build(*window, trace, ok=False)
        build("--start-us", "4", trace, ok=False)
        build("--first-compile-pid", "0", trace, ok=False)
        build(*window, "--name", "Dock", cold, ok=False)
        build(*window, "--rank", "samples", cold, ok=False)
        build(*window, "--legacy-fpcr", "0", cold, ok=False)
        build(*window, "--end-us", "4", cold, ok=False)
        build(*window, cold, trace, ok=False)
        build(cold, ok=False)
        build("--name", "Find", trace, ok=False)
        build("--limit", "257", trace, ok=False)
        bad = d / "mismatch"
        bad.write_text("ur2p1 cache 1 Finder 1 22222222-2222-2222-2222-222222222222\n")
        assert "UUID" in build(trace, bad, ok=False).stderr
        assert "UUID" in build(*window, bad, ok=False).stderr
        old = d / "old"
        old.write_text("hotpc27 finder 1 1 3 18400 0\n")
        build(old, ok=False)
        assert build("--legacy-fpcr", "0", old).stdout.splitlines() == [header + "1", rows[0]]
        # A stop after __text must not make a candidate eligible.
        with path.with_suffix(".01").open("r+b") as stream:
            stream.seek(PAGE + 1028)
            stream.write(pack("<I", 0xd503201f) + ret)
        build(*window, cold, ok=False)
        updated = hashlib.sha256(path.with_suffix(".01").read_bytes()[PAGE:]).hexdigest()
        assert updated != digest
        # A new selection must read fresh bytes. Its first PC has a stop,
        # but neither FPCR of the next PC can use the stop past __text.
        assert list(dsc.select(keys, 3, require_bound=True)) == [
            (rows[0].replace(digest, updated), *keys[0])]
        assert build("--first-compile-pid", "1", trace).stdout.splitlines() == [
            header + "1", rows[0].replace(digest, updated)]
        with path.with_suffix(".01").open("r+b") as stream:
            stream.seek(88)
            stream.write(b"x")
        build(trace, ok=False)


if __name__ == "__main__":
    main()
