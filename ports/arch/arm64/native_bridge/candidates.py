#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Screen 26B131 NativeBridge candidates in P5 profiles, one report per log.

Use --assume-26b131 only for independently identified legacy recordings.
Sample PCs identify JIT block starts. The last sample field is a host offset.
Optional ur2c1 counts describe a separate run and never weight CPU samples.
"""
import argparse
from collections import Counter, defaultdict
from contextlib import ExitStack
import gzip
import hashlib
import json
from pathlib import Path
import runpy
import struct

SCRIPTS = Path(__file__).resolve().parents[4] / "scripts"
profile = runpy.run_path(str(SCRIPTS / "unrosetta2-profile.py"))
UUID = "C208F2EB-29B0-3D9E-BA56-45FD90E37B16"
# Same two 16 KiB pages as CompareRule and NativeRule.
PAGES = {
    0x185550000: "f642dfd476364f2d7152b60871b965993fa96ff5f4142c7264f922f133d72aa2",
    0x185554000: "bb3e86ce39ee8d9fc586d188bb493172861d607db6d2ffc02eac132341f98b7c",
}
PLATFORM = "libsystem_platform.dylib"
MATH = "libsystem_m.dylib"
VECTOR = {"Accelerate", "vecLib", "vImage", "libvMisc.dylib", "libvDSP.dylib",
          "libBLAS.dylib", "libLAPACK.dylib", "libBNNS.dylib", "libSparseBLAS.dylib",
          "libLinearAlgebra.dylib", "libswiftAccelerate.dylib", "libswiftsimd.dylib"}
STARTS = {"strlen": 0x185552b40, "strnlen": 0x185552aa0, "strcmp": 0x1855570f0,
          "strncmp": 0x185557370, "memchr": 0x185553060, "memcmp": 0x185553170}

# Exact block starts only. +0 in strcmp is also the byte loop's branch target.
# "next" requires a preceding vector, "mixed" can include the first vector
# (even strcmp +0x40, reached after a scalar page crossing via +0x80).
# The PC at a loop's conditional exit does not say which successor was taken.
ROLES = {
    "strlen": dict(first=(0x34,), next=(0x30,), tail=(0x40,)),
    "strnlen": dict(setup=(8, 0xc), first=(0x44,), next=(0x40,),
                    check=(0x50,), tail=(0x58, 0x68, 0x70)),
    "strcmp": dict(align=(8, 0x64, 0x78), setup=(0x24, 0x2c, 0x80),
                   first=(0x38,), mixed=(0x40, 0x90),
                   check=(0x5c,), tail=(0x1c, 0xac)),
    "strncmp": dict(align=(8, 0x10, 0x24, 0x80, 0x84, 0x98, 0xa0),
                    setup=(0x34, 0x3c, 0x48, 0x50, 0xa8), first=(0x58,),
                    next=(0x5c,), mixed=(0xb0,), check=(0x78, 0xcc),
                    tail=(0x2c, 0xd4, 0xdc, 0xfc)),
    "memchr": dict(setup=(8, 0xc, 0x90), first=(0x48, 0xc8), next=(0x40, 0xc0),
                   check=(0x54,), tail=(0x5c, 0x68, 0xd4)),
    "memcmp": dict(setup=(8,), first=(0xc,), next=(0x20,), check=(0x38,),
                   tail=(0x40, 0x48, 0x60, 0x68),
                   short=(0x8c, 0x94, 0xa4, 0xa8, 0xb0, 0xc0, 0xc4, 0xd0,
                          0x100, 0x110, 0x118)),
}

# Original backward branches, expressed as source and target block offsets.
# Include the byte alignment paths separately from the main vector loops.
BACK_EDGES = {
    "strlen": ((0x30, 0x30),),
    "strnlen": ((0x50, 0x40),),
    "strcmp": ((8, 0), (0x5c, 0x40), (0x78, 0x64), (0x90, 0x90)),
    "strncmp": ((0x24, 8), (0x78, 0x5c), (0xa0, 0x84), (0xcc, 0xb0)),
    "memchr": ((0x54, 0x40), (0xc0, 0xc0)),
    "memcmp": ((0x38, 0x20), (0x110, 0x100)),
}


def verify(cache):
    if cache.uuid != UUID:
        raise ValueError("expected the 26B131 ARM64e cache")
    for pc, digest in PAGES.items():
        if hashlib.sha256(cache.read(pc, 16384)).hexdigest() != digest:
            raise ValueError(f"unexpected platform page at {pc:#x}")
    for name, pc in STARTS.items():
        suffix = "$VARIANT$Base" if name in ("strcmp", "strncmp") else ""
        if cache.describe(pc) != (PLATFORM, pc, "__platform_" + name + suffix):
            raise ValueError(f"unexpected function start for {name}")


def role(name, offset):
    if offset == 0:
        return "entry"
    return next((key for key, offsets in ROLES[name].items() if offset in offsets), "other")


def samples(stream, assume):
    kinds, blocks, lost = defaultdict(Counter), defaultdict(Counter), Counter()
    meta, ids = Counter(), set()
    # Skip the much larger optional translation log before parsing.
    lines = (line for line in stream if not line.startswith(b"ur2p1 block "))
    for tag, pid, name, _, values in profile["records"](lines, meta, ids):
        key = name, pid
        if tag == b"lost":
            lost[key] += values[0]
        elif tag == b"sample":
            _, kind, pc, _ = values
            kinds[key][kind] += 1
            if kind == "jit":
                blocks[key][pc] += 1
    if meta["malformed"] or meta["error"] or not kinds:
        raise ValueError("missing samples, malformed records or sampler error")
    if ids and ids != {UUID}:
        raise ValueError("profile/cache UUID mismatch")
    if not ids and not assume:
        raise ValueError("missing profile UUID, verify the source before using --assume-26b131")
    return kinds, blocks, lost, "recorded" if ids else "assumed"


def summarize(cache, pcs, kinds, lost):
    rows = {name: Counter() for name in STARTS}
    extra = defaultdict(Counter)
    for pc, n in pcs.items():
        base = cache.image(pc)
        if base is None:
            continue
        image = cache.images[base]
        if image not in VECTOR and image not in (MATH, PLATFORM, "libsystem_c.dylib"):
            continue
        _, start, symbol = cache.describe(pc)
        label = symbol or hex(start or pc)
        if image == MATH or image in VECTOR or (
                image == PLATFORM and label.startswith("__platform_memset_pattern")):
            # Include stripped functions and setup costs in the module screen.
            extra["math" if image == MATH else "vector"][image + "/" + label] += n
        else:
            name = label.lstrip("_").removeprefix("platform_").split("$")[0]
            if image == PLATFORM and name in rows and start == STARTS[name]:
                rows[name][pc - start] += n
            elif name.startswith(("str", "memchr", "wmemchr", "memccpy")):
                # Keep resolvers, other variants and related functions separate.
                extra["other_strings"][image + "/" + label] += n
    functions = {}
    for name, offsets in rows.items():
        roles = Counter()
        for offset, n in offsets.items():
            roles[role(name, offset)] += n
        functions[name] = dict(start=hex(STARTS[name]), samples=offsets.total(), roles=roles,
                               offsets={hex(k): v for k, v in sorted(offsets.items())})
    groups = {key: dict(samples=extra[key].total(), functions=dict(extra[key].most_common()))
              for key in ("math", "vector", "other_strings")}
    string_roles = Counter()
    for name, row in functions.items():
        if name != "memcmp":
            string_roles.update(row["roles"])
    return dict(samples=kinds.total(), jit=kinds["jit"], lost=lost, functions=functions,
                strings=string_roles.total(), string_roles=string_roles, **groups)


def report(path, cache, assume):
    with (gzip.open if path.suffix == ".gz" else open)(path, "rb") as stream:
        kinds, blocks, lost, identity = samples(stream, assume)
    processes = []
    for name, pid in sorted(kinds):
        key = name, pid
        row = summarize(cache, blocks[key], kinds[key], lost[key])
        processes.append(dict(name=name, pid=pid, **row))
    # Windows from the same capture can overlap. Never combine input files.
    totals = {k: sum(row[k] for row in processes) for k in ("samples", "jit", "lost", "strings")}
    for k in ("next", "mixed", "check"):
        totals[k] = sum(row["string_roles"][k] for row in processes)
    for k in ("math", "vector", "other_strings"):
        totals[k] = sum(row[k]["samples"] for row in processes)
    return dict(log=path.name, identity=identity, totals=totals, processes=processes)


def counter_report(path, assume):
    """Retain observed back edges only. top128 omits entire source rows."""
    recording = runpy.run_path(str(SCRIPTS / "unrosetta2-counts.py"))["Recording"]
    sessions, ids = {}, set()
    with (gzip.open if path.suffix == ".gz" else open)(path, "rb") as stream:
        for line in stream:
            # Some counter runs also include the sampler's identity rows.
            if line.startswith(b"ur2p1 cache "):
                ids.add(profile["record"](line.split())[-1][0])
            if not line.startswith(b"ur2c1 "):
                continue
            _, tag, pid, name, time, *values = line.split()
            key = name.decode("ascii"), int(pid)
            if tag == b"begin" and values in ([b"all"], [b"top128"]) and key not in sessions:
                sessions[key] = recording(int(time), values[0].decode())
            elif key in sessions:
                sessions[key].add(tag.decode("ascii"), int(time), values)
            else:
                raise ValueError("invalid counter session")
    if ids and ids != {UUID}:
        raise ValueError("counter/cache UUID mismatch")
    if not sessions:
        raise ValueError("missing counter sessions")
    if not ids and not assume:
        raise ValueError("missing counter UUID, verify the source before using --assume-26b131")
    labels = {(STARTS[fn] + a, STARTS[fn] + b): f"{fn}+{a:#x}->+{b:#x}"
              for fn, pairs in BACK_EDGES.items() for a, b in pairs}
    result = []
    for (name, pid), session in sorted(sessions.items()):
        if session.pending or not session.totals:
            raise ValueError("incomplete counter batch")
        edges = Counter()
        for (src, dst), n in session.edges.items():
            pair = tuple(int(x.split(b"/")[0], 16) for x in (src, dst))
            if pair in labels:
                edges[labels[pair]] += n
        result.append(dict(name=name, pid=pid, mode=session.mode, entries=session.totals["entries"],
                           shown_entries=session.blocks.total(), back_edges=dict(edges.most_common())))
    return dict(log=path.name, identity="recorded" if ids else "assumed", processes=result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logs", nargs="+", type=Path)
    parser.add_argument("--dsc", type=Path, required=True)
    parser.add_argument("--assume-26b131", action="store_true")
    parser.add_argument("--counts", type=Path, help="independent 26B131 ur2c1 recording")
    args = parser.parse_args()
    try:
        with ExitStack() as stack:
            cache = profile["Cache"](args.dsc, stack)
            verify(cache)
            result = dict(uuid=cache.uuid, profiles=[
                report(path, cache, args.assume_26b131) for path in args.logs])
            if args.counts:
                result["counts"] = counter_report(args.counts, args.assume_26b131)
            print(json.dumps(result, indent=2))
    except (ValueError, OSError, struct.error, EOFError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
