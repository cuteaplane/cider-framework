#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Break down P5 objc_arc samples by function family and original JIT block.

python3 objc_arc_profile.py --dsc /path/to/dyld_shared_cache_arm64e --name Finder warm.log.prof
Use --assume-26b131 only for an independently identified legacy log without UUIDs.
Counts refer to sampled blocks, never individual instructions or successful CASes.
"""
import argparse
from collections import Counter, defaultdict
from contextlib import ExitStack
import gzip
import hashlib
from pathlib import Path
import re
import runpy
import struct

profile = runpy.run_path(str(Path(__file__).resolve().parents[3] / "scripts/unrosetta2-profile.py"))
UUID = "C208F2EB-29B0-3D9E-BA56-45FD90E37B16"
# _objc_retain through the final _objc_release_x28 slow branch in 26B131.
DIGEST = "9cd7aa5f3efa1908bf860c89a00b1caa8a3e5eb4f87ca11b8f89c9b4963a182f"


def layout(cache):
    if cache.uuid != UUID:
        raise ValueError("ARC block classification requires the 26B131 arm64e DSC")
    bases = [va for va, name in cache.images.items() if name == "libobjc.A.dylib"]
    if len(bases) != 1:
        raise ValueError("missing or ambiguous libobjc")
    base, = bases
    _, names = cache.functions(base)
    symbols = {profile["string"](*data): addr for addr, data in names.items()}
    start = symbols.get("_objc_retain")
    if not start or hashlib.sha256(cache.read(start, 0x1598)).hexdigest() != DIGEST:
        raise ValueError("ARC text does not match 26B131")
    for i, reg in enumerate([*range(16), *range(19, 29)]):
        suffix = f"_x{reg}" if reg else ""
        for family, offset, stride in (("retain", 0, 0x44), ("release", 0x6f8, 0x90)):
            name = f"_objc_{family}{suffix}"
            pc = start + offset + stride * i
            if symbols.get(name) != pc or cache.describe(pc)[1:] != (pc, name):
                raise ValueError(f"unexpected function start for {name}")
    text = cache.commands(base)[1]
    if not text or base in cache.incomplete:
        raise ValueError("incomplete libobjc metadata")
    return text


def samples(path, cache, text, args):
    kinds = defaultdict(Counter)
    blocks = defaultdict(Counter)
    lost = Counter()
    meta, identities = Counter(), set()
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rb") as stream:
        # A P5 log can contain millions of irrelevant translation events.
        lines = (line for line in stream if line.startswith(
            (b"ur2p1 sample ", b"ur2p1 cache ", b"ur2p1 lost ", b"ur2p1 error ")))
        for tag, pid, name, _, values in profile["records"](lines, meta, identities):
            if (args.name and name != args.name) or (args.pid is not None and pid != args.pid):
                continue
            key = name, pid
            if tag == b"lost":
                lost[key] += values[0]
            elif tag == b"sample":
                _, kind, pc, _ = values
                kinds[key][kind] += 1
                if kind == "jit" and text[0] <= pc < text[1]:
                    blocks[key][pc] += 1
    if meta["malformed"] or meta["error"]:
        raise ValueError(f"{meta['malformed']} malformed records, {meta['error']} sampling errors")
    if identities and identities != {cache.uuid}:
        raise ValueError("log and DSC UUIDs differ")
    if not identities and not args.assume_26b131:
        raise ValueError("no UUID record, verify this log before using --assume-26b131")
    if not kinds:
        raise ValueError("no matching samples")
    print(f"{path.name} dsc={cache.uuid} identity={'recorded' if identities else 'assumed'}")
    for key in sorted(kinds):
        report(cache, key, kinds[key], blocks[key], lost[key], args.offsets)


def report(cache, key, kinds, blocks, lost, offsets):
    families = defaultdict(Counter)
    shared = 0
    for pc, count in blocks.items():
        module, start, symbol = cache.describe(pc)
        if "objc_arc" not in profile["focus"](module, symbol):
            continue
        offset = pc - start
        # LC_FUNCTION_STARTS assigns the common release RET and custom RR
        # trampoline to retain_x28. Keep the P5 total but split those PCs out.
        if symbol == "_objc_retain_x28" and offset >= 0x44:
            shared += count
            continue
        family = re.sub(r"_x[0-9]+$", "", symbol.lstrip("_"))
        families[family][offset] += count

    total, jit = sum(kinds.values()), kinds["jit"]

    def share(n):
        return f"{n} ({100*n/total:.3f}% all)"

    arc = sum(row.total() for row in families.values()) + shared
    print(f"  {key[0]} pid={key[1]} samples={total} jit={jit} lost={lost} objc_arc={share(arc)}")
    for name, row in sorted(families.items(), key=lambda item: -item[1].total()):
        detail = " ".join(f"+0x{k:x}={n}" for k, n in row.most_common()) if offsets else ""
        print(f"    {name} {share(row.total())} {detail}".rstrip())
    retain, release = families["objc_retain"], families["objc_release"]
    print(f"    shared_release_tail {share(shared)}")
    print(f"    lookup_blocks {share(retain[8] + release[8])} "
          f"CAS_blocks {share(retain[0x30] + release[0x2c])}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logs", type=Path, nargs="+")
    parser.add_argument("--dsc", required=True, type=Path)
    parser.add_argument("--assume-26b131", action="store_true")
    parser.add_argument("--name")
    parser.add_argument("--pid", type=int)
    parser.add_argument("--offsets", action="store_true")
    args = parser.parse_args()
    try:
        with ExitStack() as stack:
            cache = profile["Cache"](args.dsc, stack)
            text = layout(cache)
            for path in args.logs:
                samples(path, cache, text, args)
    except (OSError, ValueError, struct.error) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
