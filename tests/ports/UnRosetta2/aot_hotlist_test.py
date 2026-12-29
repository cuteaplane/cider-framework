#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise ur2p1 matching, DSC binding and optional C++ replay without firmware."""

import gzip
import hashlib
from pathlib import Path
from struct import pack_into
import subprocess
import sys
import tempfile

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
        assert p.stderr.splitlines()[1:] == ["18400 0 3 2 1 30 16", "18404 400000 1 1 1 100 32"]
        if len(sys.argv) == 2:
            manifest = d / "list"
            manifest.write_text(p.stdout)
            subprocess.run([sys.argv[1], root, manifest], check=True, timeout=10)
        assert build("--name", "Finder", "--limit", "1", "--rank", "compile",
                     trace).stdout.splitlines() == [header + "1", rows[1]]
        assert "18400 0 2 1 1 10 16" in build("--name", "Finder", trace).stderr
        build("--name", "Find", trace, ok=False)
        build("--limit", "257", trace, ok=False)
        bad = d / "mismatch"
        bad.write_text("ur2p1 cache 1 Finder 1 22222222-2222-2222-2222-222222222222\n")
        assert "UUID" in build(trace, bad, ok=False).stderr
        old = d / "old"
        old.write_text("hotpc27 finder 1 1 3 18400 0\n")
        build(old, ok=False)
        assert build("--legacy-fpcr", "0", old).stdout.splitlines() == [header + "1", rows[0]]
        with path.with_suffix(".01").open("r+b") as stream:
            stream.seek(88)
            stream.write(b"x")
        build(trace, ok=False)


if __name__ == "__main__":
    main()
