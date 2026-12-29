#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise profile selection and the private JIT address map without firmware."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile

import guest


def fixture():
    a = guest.Arm64()
    a.movz(19, 256)
    a.label("outer")
    a.movz(20, 60000)
    a.label("inner")
    a.ldr64(5, 31)
    a.emit(0xF1000694)  # subs x20, x20, #1
    a.b_cond(guest.COND_NE, "inner")
    a.movz(16, 20)  # getpid, also starts another instruction budget
    a.svc()
    a.emit(0xF1000673)  # subs x19, x19, #1
    a.b_cond(guest.COND_NE, "outer")
    guest.emit_exit(a, 17)
    return guest.build_padded_arm64(a.assemble())


def check(runner, session, selection, blocks):
    env = dict(os.environ, UNROSETTA2_PROFILE=selection, UNROSETTA2_PROFILE_BLOCKS=str(blocks))
    p = subprocess.run([runner, "--session-dir", session, "--", "/loop.macho"],
                       env=env, capture_output=True, text=True, timeout=15)
    assert p.returncode == 17 and not p.stdout, (p.returncode, p.stdout, p.stderr[:500])
    return [x.split() for x in p.stderr.splitlines() if x.startswith("ur2p1 ")]


def main():
    with tempfile.TemporaryDirectory(prefix="cider-guest-profile-") as tmp:
        session = Path(tmp)
        root = session / "root"
        root.mkdir(mode=0o700)
        (root / "loop.macho").write_bytes(fixture())
        assert not check(sys.argv[1], session, "loop.macho.extra,loop", 1)
        for detail in (0, 1):
            rows = check(sys.argv[1], session, "other,loop.macho", detail)
            assert rows and rows[0][1] == "reset", rows[:3]
            ranges = {}
            hits = 0
            for row in rows:
                assert row[2:4] == rows[0][2:4] and row[3] == "loop.macho"
                assert row[1] in ("block", "reset", "sample", "lost"), row
                if row[1] == "block":
                    assert len(row) == 10 and int(row[7], 16) and 0 < int(row[8]) < 4096
                    ranges[row[5]] = int(row[8])
                if row[1] == "sample" and row[6] == "jit":
                    assert int(row[7], 16) >= guest.TEXT_BASE
                    if detail:
                        assert int(row[8], 16) < ranges[row[7]]
                    hits += 1
            assert bool(ranges) == bool(detail)
            assert hits, rows[:5]


if __name__ == "__main__":
    main()
