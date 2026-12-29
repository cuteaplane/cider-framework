#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Rank cross-process DSC translations from one complete ur2p1 block log.

Write a bounded ur2-aot-v1 list to stdout and a JSON census to stderr.
Only the offline, read-only DSC checks apply here. No host code is imported.
"""

import argparse
from collections import Counter, defaultdict
from contextlib import closing
import gzip
import hashlib
import heapq
from itertools import groupby
import json
from operator import itemgetter
from pathlib import Path
import re
import sqlite3
import struct
import sys
from uuid import UUID

from hotlist import Cache, FPCR_MASK, collect


def translations(path, names, cache, report, legacy):
    owners = {}
    identified = set()
    selected = set()
    digest = hashlib.sha256()
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rb") as stream:
        for line in stream:
            digest.update(line)
            if not line.startswith(b"ur2p1 "):
                continue
            fields = line.split()
            if len(fields) < 4:
                raise ValueError("malformed profile header")
            tag, owner, label = fields[1:4]
            pid, name = int(owner), label.decode("ascii")
            if not owner.isdigit() or not 0 < pid < 2**32 or not re.fullmatch(r"[A-Za-z0-9._-]{1,127}", name):
                raise ValueError("invalid profile owner")
            # Check identity before filtering, including exec into another name.
            if owners.setdefault(pid, name) != name:
                raise ValueError(f"ambiguous PID {pid} changed name")
            if tag == b"cache":
                if (len(fields) != 6 or not fields[4].isdigit() or
                        UUID(fields[5].decode("ascii")).hex != cache.uuid):
                    raise ValueError("profile UUID does not match DSC")
                if pid in identified or pid in selected:
                    raise ValueError(f"repeated or late cache identity for PID {pid}")
                identified.add(pid)
            if names and name not in names:
                continue
            if tag in (b"error", b"fork"):
                raise ValueError(f"cannot establish an independent profile for PID {pid}")
            if tag != b"block":
                continue
            _, _, _, _, time, pc, fpcr, host, size, ns = fields
            if (not (time.isdigit() and size.isdigit() and ns.isdigit()) or
                    not re.fullmatch(rb"[\da-fA-F]{1,16} [\da-fA-F]{1,8} [\da-fA-F]{1,16}",
                                     b" ".join((pc, fpcr, host)))):
                raise ValueError(f"malformed block for PID {pid}")
            time, size, ns = int(time), int(size), int(ns)
            pc, fpcr, host = int(pc, 16), int(fpcr, 16), int(host, 16)
            if (not 0 <= time < 2**63 or not 0 <= ns < 2**63 or not 0 < size < 2**63 or
                    not 0 < host < host + size <= 2**64 or not 0 <= pc < 2**64 or
                    pc % 4 or fpcr & ~FPCR_MASK):
                raise ValueError(f"invalid block for PID {pid}")
            selected.add(pid)
            report["blocks"] += 1
            report["compile_ns"] += ns
            report["hot_bytes"] += size
            if cache.base <= pc < cache.end:
                report["in_range"] += 1
                yield pc, fpcr, pid, time, ns, size

    report["sha256"] = digest.hexdigest()
    report["identity"] = "ur2p1 cache"
    if legacy:
        if identified or legacy != (cache.uuid, report["sha256"]):
            raise ValueError("expected a UUID-less log matching the supplied legacy identity")
        report["identity"] = "external legacy attribution (no UUID in log)"
    elif selected - identified:
        raise ValueError("missing per-process cache UUID")
    report["processes"] = {pid: owners[pid] for pid in sorted(selected)}


def shared(db, report):
    # The primary key provides PC order without a second sort. A reset may
    # trigger more compiles in a process, but never creates another consumer.
    query = "SELECT pc,fpcr,pid,us,ns,size FROM first ORDER BY pc,fpcr,pid"
    for key, group in groupby(db.execute(query), itemgetter(0, 1)):
        rows = list(group)
        report["unique_keys"] += 1
        report["first_blocks"] += len(rows)
        if len(rows) >= 2:
            report["cross_keys"] += 1
            yield key, rows


def candidates(cache, db, report, samples):
    for line, key, rows in cache.select_sorted(shared(db, report)):
        first_us = min(r[3] for r in rows)
        # end_us is truncated. Require the first completion's entire
        # microsecond to precede the consumer's earliest possible start.
        later = [r for r in rows if (r[3] - first_us - 1) * 1000 >= r[4]]
        count = len(rows)
        stats = report["by_process_count"][count]
        stats["keys"] += 1
        stats["first_ns"] += sum(r[4] for r in rows)
        stats["first_bytes"] += sum(r[5] for r in rows)
        stats["later_blocks"] += len(later)
        ns = sum(r[4] for r in later)
        size = sum(r[5] for r in later)
        stats["later_ns"] += ns
        stats["later_bytes"] += size
        for _, _, pid, _, cost, nbytes in later:
            consumer = report["consumers"][pid]
            consumer["blocks"] += 1
            consumer["ns"] += cost
            consumer["bytes"] += nbytes
        if not later:
            continue
        # Prefer broad reuse. Break ties by reproducible cost, so a long
        # scheduling pause in just one process cannot win the ranking.
        minimum = min(r[4] for r in rows)
        rank = (count, len(later), minimum, min(r[5] for r in rows))
        item = dict(pc=hex(key[0]), fpcr=hex(key[1]), processes=count, min_ns=minimum,
                    later_blocks=len(later), later_ns=ns, later_bytes=size)
        if samples is not None:
            h = samples.get(key)
            if not h or len(h.processes) != count:
                continue
            item["samples"] = h.samples
            rank = (count, h.samples, *rank[1:])
        yield (*rank, -key[0], -key[1]), line, item


def analyze(path, cache, names, limit, sampled, legacy=None):
    if not int(cache.uuid, 16):
        raise ValueError("missing DSC UUID")
    report = dict(uuid=cache.uuid, blocks=0, compile_ns=0, hot_bytes=0, in_range=0, first_blocks=0, unique_keys=0,
                  cross_keys=0, by_process_count=defaultdict(Counter), consumers=defaultdict(Counter))
    # Bound the in-memory B-tree at 256 MiB. Never spill all block records
    # to a temporary file or materialize millions of Python keys.
    with closing(sqlite3.connect(":memory:")) as db:
        db.executescript("""
            PRAGMA page_size=4096;
            PRAGMA max_page_count=65536;
            CREATE TABLE first(pc INTEGER, fpcr INTEGER, pid INTEGER, us INTEGER,
                               ns INTEGER, size INTEGER, PRIMARY KEY(pc,fpcr,pid)) WITHOUT ROWID;
        """)
        db.executemany("""
            INSERT INTO first VALUES(?,?,?,?,?,?)
            ON CONFLICT DO UPDATE SET us=excluded.us, ns=excluded.ns, size=excluded.size
            WHERE (excluded.us,excluded.ns,excluded.size) < (us,ns,size)
        """, translations(path, names, cache, report, legacy))
        samples = collect([path], names, cache) if sampled else None
        ranked = heapq.nlargest(limit, candidates(cache, db, report, samples), key=itemgetter(0))
    report["selected"] = [item for _, _, item in ranked]
    report["selected_totals"] = {k: sum(row[k] for row in report["selected"])
                                 for k in ("later_blocks", "later_ns", "later_bytes")}
    return [line for _, line, _ in ranked], report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dsc", required=True, type=Path)
    parser.add_argument("--name", action="append", help="exact process name, repeatable")
    parser.add_argument("--limit", type=int, default=64)
    parser.add_argument("--rank", choices=("compile", "samples"), default="compile",
                        help="samples requires matched JIT samples in every compiling process")
    parser.add_argument("--legacy-identity", nargs=2, metavar=("DSC_UUID", "LOG_SHA256"),
                        help="only for UUID-less profiles with a separately recorded cache UUID "
                             "and SHA-256 of the complete uncompressed log")
    parser.add_argument("log", type=Path)
    args = parser.parse_args()
    if not 1 <= args.limit <= 256:
        parser.error("limit must be 1..256")
    cache = Cache(args.dsc)
    legacy = None
    if args.legacy_identity:
        uuid, digest = args.legacy_identity
        legacy = UUID(uuid).hex, digest.lower()
    entries, report = analyze(args.log, cache, args.name, args.limit, args.rank == "samples", legacy)
    if not entries:
        report["error"] = "no eligible cross-process compilations"
    print(json.dumps(report, sort_keys=True, indent=2), file=sys.stderr)
    if not entries:
        sys.exit(1)
    print("ur2-aot-v1", cache.uuid, f"{cache.base:x}", len(entries))
    print(*entries, sep="\n")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, EOFError, RuntimeError, struct.error, sqlite3.Error) as exc:
        sys.exit(f"reuse: {exc}")
