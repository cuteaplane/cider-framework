#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise sampling and private x64 execution counters without firmware."""

import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

import bsd_fs
import dynamic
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


def branch_fixture():
    a = guest.Arm64()
    # BR to three targets, then a warm BLR with a RET (not a probe).
    a.movz(19, 4)
    a.adr(10, "first")
    a.b("dispatch")
    a.label("dispatch")
    a.emit(0xD61F0140)  # br x10
    a.label("first")
    a.emit(0xF1000673)  # subs x19, x19, #1
    a.b_cond(guest.COND_NE, "dispatch")
    a.adr(10, "second")
    a.b("dispatch")
    a.label("second")
    a.adr(10, "third")
    a.b("dispatch")
    a.label("third")
    a.movz(11, 5)
    a.adr(12, "callee")
    a.b("call")
    a.label("call")
    a.emit(0xD63F0180)  # blr x12
    a.emit(0xF100056B)  # subs x11, x11, #1
    a.b_cond(guest.COND_NE, "call")
    guest.emit_exit(a, 17)
    a.label("callee")
    a.emit(0xD65F03C0)  # ret
    return guest.build_padded_arm64(a.assemble())


def memory_fixture():
    a = guest.Arm64()
    a.emit(0xD10103FF)  # sub sp, sp, #64
    a.add_imm(7, 31, 0)
    a.mov_reg(8, 7)
    a.movk(8, 0xAB00, 48)
    a.movz(9, 0)
    # Tagged X8 takes the callback, untagged X7 the direct path.
    # Alternate across several cold slabs, checking every result.
    for _ in range(100):
        a.add_imm(9, 9, 1)
        a.emit(0xF90000E9)  # str x9, [x7]
        a.ldr64(10, 8)
        a.cmp_reg(9, 10)
        a.b_cond(guest.COND_NE, "fail")
        a.add_imm(9, 9, 1)
        a.emit(0xF9000109)  # str x9, [x8]
        a.ldr64(10, 7)
        a.cmp_reg(9, 10)
        a.b_cond(guest.COND_NE, "fail")
    a.movz(16, 0)  # indirect exit via x0
    a.movz(0, 1)
    a.movz(1, 17)
    a.svc()
    a.label("fail")
    guest.emit_exit(a, 18)
    return guest.build_padded_arm64(a.assemble())


def fault_fixture():
    a = guest.Arm64()
    a.movz(7, 0x1000)
    a.ldr64(10, 7)
    a.emit(0xF90000E9)
    guest.emit_exit(a, 17)
    return guest.build_padded_arm64(a.assemble())


def cache_fixture():
    a = guest.Arm64()
    a.movz(19, 4)
    a.label("body")
    a.ldr64(10, 31)
    a.adr(7, "body")
    a.emit(0xD50B7527)  # ic ivau, x7
    a.emit(0xF1000673)
    a.b_cond(guest.COND_NE, "body")
    a.emit(0xD508751F)  # ic iallu
    a.ldr64(10, 31)
    guest.emit_exit(a, 17)
    return guest.build_padded_arm64(a.assemble())


def fork_exec_fixture(root):
    a = guest.Arm64()
    # Re-enter an inherited translation before replacing the image.
    a.movz(19, 0)
    a.b("shared")
    a.label("shared")
    a.ldr64(20, 31)
    a.cmp_imm(19, 0)
    a.b_cond(guest.COND_NE, "child")
    a.movz(19, 1)
    a.movz(16, 2)  # fork
    a.svc()
    a.b_cond(guest.COND_CS, "fail")
    a.cmp_imm(1, 0)
    a.b_cond(guest.COND_NE, "shared")
    for reg in (1, 2, 3):
        a.movz(reg, 0)
    a.movz(16, 7)  # wait4
    a.svc()
    a.b_cond(guest.COND_CS, "fail")
    guest.emit_exit(a, 17)
    a.label("child")
    a.emit(0xD10043FF)  # sub sp, sp, #16
    a.adr(0, "path")
    a.emit(0xF90003E0)  # argv[0] = path
    a.b("argv_end")  # Keep these accesses out of an optional memory group.
    a.label("argv_end")
    a.emit(0xF90007FF)  # argv[1] = null
    a.add_imm(1, 31, 0)
    a.movz(2, 0)
    a.movz(16, 59)  # execve
    a.svc()
    a.label("fail")
    guest.emit_exit(a, 18)
    a.label("path")
    a.raw(b"/child\0")
    (root / "parent").write_bytes(bsd_fs.image(a.assemble()))
    a = guest.Arm64()
    guest.emit_exit(a, 23)
    (root / "child").write_bytes(bsd_fs.image(a.assemble()))
    (root / "child").chmod(0o755)
    a = guest.Arm64()
    a.mov_const(16, dynamic.MAIN_BASE + dynamic.CODE_OFF)
    dynamic._br(a, 16)
    (root / "usr/lib").mkdir(parents=True, exist_ok=True)
    (root / "usr/lib/dyld").write_bytes(dynamic.build_dyld_macho((), code=a.assemble()))
    (root / "usr/lib/dyld").chmod(0o755)


def check(runner, session, selection, blocks, counts=0, status=17, fork=False):
    env = dict(os.environ, UNROSETTA2_PROFILE=selection, UNROSETTA2_PROFILE_BLOCKS=str(blocks),
               UNROSETTA2_PROFILE_COUNTS=str(counts))
    args = (["--root", session / "root", "--", "/parent"] if fork else
            ["--session-dir", session, "--", "/loop.macho"])
    p = subprocess.run([runner, *args],
                       env=env, capture_output=True, text=True, timeout=15)
    assert p.returncode == status and not p.stdout, (p.returncode, p.stdout, p.stderr[:500])
    if status == 4:
        assert "guest read fault at 0x1000 (size 8)" in p.stderr, p.stderr
    rows = [x.split() for x in p.stderr.splitlines() if x.startswith(("ur2p1 ", "ur2c1 ", "ur2b1 ", "ur2m1 "))]
    if counts != 1:
        assert not any(row[0] == "ur2c1" for row in rows)
    if not str(counts).startswith("span="):
        assert not any(row[0] in ("ur2b1", "ur2m1") for row in rows)
    return rows


def counted(rows, kind):
    return [r for r in rows if r[:2] == ["ur2c1", kind]]


def span_totals(rows, lo):
    buckets = [r for r in rows if r[:2] == ["ur2b1", "span"] and int(r[6], 16) == lo]
    assert buckets and all(len(r) == 21 and int(r[4]) <= int(r[5]) for r in buckets)
    assert all(a[5] == b[4] for a, b in zip(buckets, buckets[1:]))
    return [sum(map(int, column)) for column in zip(*(r[8:] for r in buckets))]


def report(session, rows, valid=True, paths=False, extra=()):
    path = session / "counts.log"
    path.write_text("".join(" ".join(row) + "\n" for row in rows))
    script = Path(__file__).resolve().parents[3] / "scripts/unrosetta2-counts.py"
    p = subprocess.run([sys.executable, "-B", script, path, "--top", "1", *extra] +
                       (["--paths"] if paths else []),
                       capture_output=True, text=True, timeout=10)
    assert (p.returncode == 0) == valid, (p.stdout, p.stderr)
    return p.stdout if valid else p.stderr


def check_counter_writes(runner, session):
    # Preserve write boundaries. A short executable name hides the split
    # that occurred with long lines on the shared desktop stderr stream.
    name = "m" * 127
    (session / "root" / name).write_bytes(branch_fixture())
    env = dict(os.environ, UNROSETTA2_PROFILE=name, UNROSETTA2_PROFILE_BLOCKS="0",
               UNROSETTA2_PROFILE_COUNTS="1")
    reader, writer = socket.socketpair(type=socket.SOCK_SEQPACKET)
    rows = []
    with reader:
        with writer:
            p = subprocess.run([runner, "--session-dir", session, "--", "/" + name],
                               env=env, stdout=subprocess.PIPE, stderr=writer, timeout=15)
        assert p.returncode == 17 and not p.stdout
        reader.settimeout(2)
        while packet := reader.recv(4096):
            if b"ur2c1 " in packet:
                assert packet.startswith(b"\nur2c1 ") and packet.endswith(b"\n"), packet
                assert packet.count(b"\n") == 2 and 128 < len(packet) <= 4096
                rows.append(packet.decode().split())
    assert len(counted(rows, "begin")) == len(counted(rows, "total")) == 1
    assert "identified=28/29" in report(session, rows)


def check_counts(runner, session):
    # Aggregate FPCR variants before applying the confidence threshold.
    batches = ["ur2c1 begin 1 app 1 all"]
    samples = [
        ("1000", 0, 300, "1008", 0, 285), ("2000", 0, 300, "2004", 0, 300),
        ("3000", 0, 300, "3008", 1, 300), ("4000", 0, 300, "4008", 0, 284),
        ("5000", 0, 300, "5008", 0, 300), ("5000", 1, 100, "5004", 1, 100),
        ("6ffc", 0, 300, "7000", 0, 300), ("7000", 0, 300, "7034", 0, 300),
        ("8000", 0, 255, "8008", 0, 255), ("9000", 0, 300, "9030", 0, 300),
    ]
    for pc, fp, n, dst, dest_fp, edges in samples:
        batches.append(f"ur2c1 block 1 app 2 {pc} {fp} {n} {dst} {dest_fp} {edges} 0 0 0 0")
    totals = [len(samples), len(samples), sum(r[2] for r in samples), sum(r[5] for r in samples)]
    batches.append("ur2c1 total 1 app 2 exit " + " ".join(map(str, totals + [0] * 8)))
    synthetic = [line.split() for line in batches]
    assert report(session, synthetic, paths=True).strip() == "2000+1,9000+12,1000+2"
    assert "one session" in report(session, synthetic * 2, valid=False, paths=True)
    assert "Incomplete" in report(session, synthetic[:-1], valid=False, paths=True)
    path = session / "root/loop.macho"
    rows = check(runner, session, "loop.macho", 0, 1)
    assert "one session" in report(session, rows, valid=False, paths=True)
    assert not any(r[:2] == ["ur2p1", "block"] for r in rows)
    total, = counted(rows, "total")
    # The first iteration of each inner loop is part of the setup block.
    # 256 getpid calls plus exit must leave 257 entries without a predecessor.
    entries = 256 * 60000 + 513
    assert list(map(int, total[8:])) == [entries, 15359999, 257, 0, 15360000, 0, 0, 0, 0, 0], total
    hot = max(counted(rows, "block"), key=lambda r: int(r[7]))
    assert hot[5:7] == hot[8:10] and int(hot[7]) == 256 * 59999
    assert int(hot[10]) == 256 * 59998 and int(hot[13]) == 256

    # Direct links must reach the entry counter. The first iteration
    # belongs to a preceding setup block even though its PC range overlaps.
    pc = int(hot[5], 16)
    n = 256 * 59999
    rows = check(runner, session, "loop.macho", 0, f"span=1000-1004,{pc:x}-{pc+12:x}")
    assert span_totals(rows, 0x1000) == [0] * 13
    # All sampled table IPs in this loop belong to one LDR X5, [SP].
    # Detect stale site ranges, a wrong GPR number or post-load sampling.
    sites = [r for r in rows if r[0] == "ur2m1"]
    assert sites
    for r in sites:
        assert len(r) == 17 and r[1] == "site" and r[6:9] == [f"{pc:x}", "r", "8"], r
        assert r[9] in ("lookup", "access") and r[10:12] == ["anon", "sp"], r
        page = int(r[16], 16)
        assert int(r[12], 16) <= page < int(r[13], 16) and page % guest.GUEST_PAGE_SIZE == 0
        assert int(r[14]) and int(r[15]) & 1
    body = span_totals(rows, pc)
    assert body[:3] == [n, n, 3 * n] and body[3] > body[2], body
    assert all(value > 0 and value % n == 0 for value in body[4:8]), body
    assert body[8:] == [n, 0, 0, 0, 0], body
    summary = report(session, rows, extra=["--spans"])
    assert f"hits={n} blocks={n} arm={3*n}" in summary
    assert f"site={pc:x} r8 samples={len(sites)}" in summary
    # A sample straddling input must not be prorated or counted twice.
    record = next(r for r in rows if r[0] == "ur2b1" and int(r[8]))
    sample = record[:4] + ["10", "20"] + record[6:]
    later = record[:4] + ["20", "30"] + record[6:]
    assert f"hits={record[8]} " in report(session, [sample, later],
                                        extra=["--spans", "--interval-us", "15", "30"])
    assert "incomplete block" in report(session, [record[:-1] + ["1"]], valid=False, extra=["--spans"])
    rows = check(runner, session, "loop.macho", 0, f"span={pc:x}-{pc+12:x},{pc:x}-{pc+4:x}")
    assert [r[-1] for r in rows if r[0] == "ur2b1"] == ["invalid-span"]

    path.write_bytes(branch_fixture())
    rows = check(runner, session, "loop.macho", 1, 1)
    total, = counted(rows, "total")
    assert list(map(int, total[8:12])) == [30, 25, 3, 1], total
    dispatch, = [r for r in counted(rows, "block") if r[7] == "6"]
    assert dispatch[8] != dispatch[11]
    assert (dispatch[10], dispatch[13], dispatch[14]) == ("4", "1", "1")
    # Only SSE4.2 hosts have the private inline probe.
    sse42 = "sse4_2" in Path("/proc/cpuinfo").read_text().split()
    assert total[16:] == (["11", "7"] if sse42 else ["0", "0"]), total
    summary = report(session, rows)
    assert "identified=28/29" in summary and "other=1" in summary
    assert ("hits=7/11" if sse42 else "hits=n/a") in summary
    assert "LR shadow" not in summary

    def with_sites(*values):
        return [r + list(map(str, values)) if r is total else r for r in rows]

    assert "LR shadow same=5/10" in report(session, with_sites(*([1, 1, 1, 1, 1, 5] * 2)))
    assert "inconsistent totals" in report(session, with_sites(*([0, 0, 0, 0, 0, 31] * 2)), valid=False)
    assert "observation totals" in report(session, with_sites(*([0] * 11 + [1])), valid=False)
    assert "field count" in report(session, with_sites(1, 2, 3), valid=False)
    assert "Incomplete final batch" in report(session, [r for r in rows if r != total])
    bad = [r for r in rows if r != dispatch]
    assert "missing block rows" in report(session, bad, valid=False)

    path.write_bytes(memory_fixture())
    for detail in (0, 1):
        rows = check(runner, session, "loop.macho", detail, 1)
        total, = counted(rows, "total")
        assert total[5] == "exit" and len(counted(rows, "block")) == (201 if detail else 128)
        assert list(map(int, total[6:16])) == [
            201, 201 if detail else 128, 201, 200, 0, 0, 200, 100, 200, 100], total
        summary = report(session, rows)
        assert "combined=200/400" in summary
        assert ("lower bounds" in summary) == (not detail)

    # Static access counts are weighted by entries. Only tagged loads
    # and stores actually visit the cold callback in this fixture.
    start = min(int(r[5], 16) for r in counted(rows, "block"))
    rows = check(runner, session, "loop.macho", 0, f"span={start:x}-{start+4096:x}")
    assert span_totals(rows, start)[8:] == [200, 100, 200, 100, 0]

    path.write_bytes(fault_fixture())
    rows = check(runner, session, "loop.macho", 0, 1, status=4)
    total, = counted(rows, "total")
    assert total[12:16] == ["1", "1", "0", "0"], total

    path.write_bytes(cache_fixture())
    rows = check(runner, session, "loop.macho", 1, 1)
    # Partial invalidation retains old slots. Full reset releases them
    # after recording the old generation, even within the same quantum.
    old, new = counted(rows, "total")
    assert (old[5], old[8], old[12]) == ("clear", "9", "4")
    assert (new[5], new[8], new[12]) == ("exit", "1", "1")
    assert new[9:12] == ["0", "0", "0"]
    assert "entries=10 without_predecessor=6" in report(session, rows)


def check_fork_exec(runner, session):
    fork_exec_fixture(session / "root")
    for selection in ("parent,child", "parent", "child"):
        rows = check(runner, session, selection, 0, 1, fork=True)
        totals = [r for r in counted(rows, "total") if int(r[8])]
        assert {r[3] for r in totals} == set(selection.split(",")), totals
        if "parent" in selection:
            fork, = [r for r in rows if r[1] == "fork"]
            before, = [r for r in totals if r[2:4] == [fork[2], "parent"]]
            parent, = [r for r in totals if r[2:4] == [fork[5], "parent"]]
            assert parent[12:16] == ["1", "0", "0", "0"]
            assert before[5] == "stop" and before[12:16] == ["1", "0", "2", "0"], before
        if "child" in selection:
            after, = [r for r in totals if r[3] == "child"]
            assert after[5] == "exit" and after[12:16] == ["0"] * 4
            if "parent" in selection:
                assert before[2] == after[2]


def main():
    with tempfile.TemporaryDirectory(prefix="cider-guest-profile-") as tmp:
        session = Path(tmp)
        root = session / "root"
        root.mkdir(mode=0o700)
        (root / "loop.macho").write_bytes(fixture())
        assert not check(sys.argv[1], session, "loop.macho.extra,loop", 1, 1)
        assert not check(sys.argv[1], session, "", 0, 1)
        check(sys.argv[1], session, "loop.macho", 1, "true")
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
        check_counts(sys.argv[1], session)
        check_counter_writes(sys.argv[1], session)
        check_fork_exec(sys.argv[1], session)


def check_cache_hints(runner):
    if "sse4_2" not in Path("/proc/cpuinfo").read_text().split():
        return 77
    for window in ("0", "1"):
        env = dict(os.environ, CIDER_OBJC_CLASS_WINDOW=window, CIDER_TEST_FILE_CLASS="1",
                   CIDER_OBJC_CACHE_HINTS="trace")
        p = subprocess.run([runner], env=env, capture_output=True, text=True, timeout=30)
        if p.returncode == 77:
            return 77
        assert p.returncode == 0, (p.returncode, p.stderr[-1000:])
        rows = [line for line in p.stderr.splitlines() if line.startswith("ur2hint1 ")]
        assert len(rows) == 4, rows
        for row in rows:
            fields = dict(field.split("=") for field in row.split()[1:])
            assert int(fields["matches"]) and int(fields["misses"]), row
            # Separate JIT runs cannot train each other. The replacement
            # case sends twice before exiting, so direct reuse must occur.
            assert (int(fields["direct"]) > 0) == (window == "1"), row
            assert (int(fields["trained"]) > 0) == (window == "1"), row
        print(window, p.stdout.strip(), *rows)
    return 0


def check_sites(runner):
    if "sse4_2" not in Path("/proc/cpuinfo").read_text().split():
        return 77
    p = subprocess.run([runner, "--sites"], capture_output=True, text=True, timeout=20)
    if p.returncode == 77:
        return 77
    assert p.returncode == 0, (p.returncode, p.stderr[-1000:])
    rows = [x.split() for x in p.stderr.splitlines() if x.startswith("ur2c1 ")]
    with tempfile.TemporaryDirectory() as root:
        summary = report(Path(root), [r for r in rows if r[3] == "objc-sites"])
        cases = report(Path(root), [r for r in rows if r[3] == "objc-cases"])
    assert cases.count("LR+SEL shadow same=") == 4, cases
    assert "LR shadow same=2/9" in summary, summary
    assert "cold=1 collision=1 selector=3 class=1 changed_IMP=1" in summary, summary
    assert "LR+SEL shadow same=4/9" in summary, summary
    assert "cold=2 collision=1 selector=0 class=1 changed_IMP=1" in summary, summary
    return 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["--objc-cache-hints"]:
        sys.exit(check_cache_hints(sys.argv[2]))
    if sys.argv[1:2] == ["--objc-sites"]:
        sys.exit(check_sites(sys.argv[2]))
    main()
