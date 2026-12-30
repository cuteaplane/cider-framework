#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Summarize private x64 JIT counter deltas in a single Cider stderr log.

Build with CIDER_UNROSETTA2_PROFILE=ON. Set UNROSETTA2_PROFILE to a comma-
separated list of exact executable names and UNROSETTA2_PROFILE_COUNTS=1.
This changes generated code and cache pressure. Measure CPU time separately.
Every ~5 s at quantum boundaries, on full cache clear, exit SVC or session
stop, the runner emits the busiest 128 translations and totals for ALL of
them. Add UNROSETTA2_PROFILE_BLOCKS=1 for all active rows (large logs).

ur2c1 begin PID IMAGE US all|top128
ur2c1 block PID IMAGE US PC FPCR entries PC0 FPCR0 edges0 PC1 FPCR1 edges1 other
ur2c1 total PID IMAGE US reason active shown entries edges0 edges1 other
            reads slow_reads writes slow_writes probes hits
            [cold collision selector class changed same] (twice or omitted)
The optional suffix partitions the same successful fused ObjC first-bucket
sends by first mismatch in two 4096-slot tables, indexed by LR and by LR
mixed with selector bits. Neither table supplies a dispatch result.
PC and FPCR are hexadecimal. Other numbers are decimal. US is the host
monotonic timestamp of a batch, not an individual event time.

Span mode also emits point samples at ordinary table lookups and final moves.
ur2m1 site PID IMAGE US PORT PC r|w BYTES lookup|access KIND REGION LO HI EPOCH PROT PAGE
PC, LO, HI and PAGE are guest hex values. LO..HI and EPOCH describe the
mapping when the engine returned. SP denotes the mapping containing the
stopped SP. Ordered, grouped and fallback accesses are outside this metric.
"""

import argparse
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
import re
import sys


FIELDS = ("active", "shown", "entries", "first", "second", "other",
          "reads", "slow_reads", "writes", "slow_writes", "probes", "hits")
OUTCOMES = ("cold", "collision", "selector", "class", "changed_IMP", "same")
SITES = tuple("lr_" + name for name in OUTCOMES)
MIXED = tuple("mixed_" + name for name in OUTCOMES)


def ratio(part, total):
    return f"{part}/{total} ({100 * part / total:.2f}%)" if total else "n/a (0 attempts)"


@dataclass
class Recording:
    start: int
    mode: str
    end: int = 0
    reason: str = ""
    totals: Counter = field(default_factory=Counter)
    blocks: Counter = field(default_factory=Counter)
    edges: Counter = field(default_factory=Counter)
    pending: list = field(default_factory=list)

    def add(self, kind, time, values):
        if time < (self.end or self.start) or (self.pending and self.pending[0][0] != time):
            raise ValueError("missing total or out-of-order batch")
        if kind == "block" and len(values) == 10:
            pc, fp, n, p0, f0, e0, p1, f1, e1, other = values
            if any(not re.fullmatch(rb"[a-fA-F0-9]{1,16}", x) for x in (pc, fp, p0, f0, p1, f1)):
                raise ValueError("invalid PC or FPCR")
            n, e0, e1, other = map(int, (n, e0, e1, other))
            if n <= 0 or min(e0, e1, other) < 0 or e0 + e1 + other > n:
                raise ValueError("inconsistent block counts")
            self.pending.append((time, pc + b"/" + fp, n, p0 + b"/" + f0, e0,
                                 p1 + b"/" + f1, e1, other))
            return
        fields = FIELDS if len(values) == 1 + len(FIELDS) else FIELDS + SITES + MIXED
        if kind != "total" or len(values) != 1 + len(fields):
            raise ValueError("unknown record or incorrect field count")
        reason = values[0].decode("ascii")
        if reason not in ("period", "exit", "clear", "stop"):
            raise ValueError("unknown report reason")
        t = dict(zip(fields, map(int, values[1:])))
        observed = sum(t.get(k, 0) for k in SITES)
        if observed != sum(t.get(k, 0) for k in MIXED):
            raise ValueError("different ObjC observation totals")
        shown = min(128, t["active"]) if self.mode == "top128" else t["active"]
        if (min(t.values()) < 0 or shown != t["shown"] or shown != len(self.pending)
                or t["first"] + t["second"] + t["other"] > t["entries"]
                or t["slow_reads"] > t["reads"] or t["slow_writes"] > t["writes"]
                or observed > t["entries"]
                or t["hits"] > t["probes"]):
            raise ValueError("inconsistent totals or missing block rows")
        for column, key in ((2, "entries"), (4, "first"), (6, "second"), (7, "other")):
            subtotal = sum(row[column] for row in self.pending)
            if subtotal > t[key] or (shown == t["active"] and subtotal != t[key]):
                raise ValueError("block rows disagree with totals")
        for _, src, n, dst0, e0, dst1, e1, _ in self.pending:
            self.blocks[src] += n
            if e0:
                self.edges[src, dst0] += e0
            if e1:
                self.edges[src, dst1] += e1
        self.pending.clear()
        self.end, self.reason = time, reason
        self.totals.update(t)

    def show(self, pid, name, top):
        print(f"{name} pid={pid} start_us={self.start} mode={self.mode}")
        if self.pending:
            print("  Incomplete final batch discarded")
        if not self.reason:
            print("  No complete batch. The recording ended before the first report.")
            return
        t = self.totals
        known = t["first"] + t["second"]
        edges = known + t["other"]
        print(f"  through_us={self.end} last={self.reason} entries={t['entries']} "
              f"without_predecessor={t['entries'] - edges}")
        print(f"  edges={edges} first={t['first']} second={t['second']} other={t['other']} "
              f"identified={ratio(known, edges)}")
        print(f"  table slow reads={ratio(t['slow_reads'], t['reads'])} "
              f"writes={ratio(t['slow_writes'], t['writes'])} "
              f"combined={ratio(t['slow_reads'] + t['slow_writes'], t['reads'] + t['writes'])}")
        print(f"  private BR/BLR hits={ratio(t['hits'], t['probes'])}")
        if SITES[0] in t:
            observed = sum(t[k] for k in SITES)
            for label, fields in (("LR", SITES), ("LR+SEL", MIXED)):
                counts = " ".join(f"{k}={t[f]}" for k, f in zip(OUTCOMES[:-1], fields))
                print(f"  ObjC first-hit {label} shadow same={ratio(t[fields[-1]], observed)} {counts}")
        print(f"  detail coverage by entries={ratio(sum(self.blocks.values()), t['entries'])} "
              f"by edges={ratio(sum(self.edges.values()), edges)}")
        if t["shown"] < t["active"]:
            print("  Hot rows are lower bounds. Some translations were omitted.")
        for key, n in self.blocks.most_common(top):
            print(f"  block {key.decode()} {n}")
        for (src, dst), n in self.edges.most_common(top):
            print(f"  edge {src.decode()} -> {dst.decode()} {n}")


def path_hints(recording):
    """Rank likely short fallthroughs. Only the JIT knows the actual branch."""
    entries, candidates = Counter(), Counter()
    for key, n in recording.blocks.items():
        entries[int(key.split(b"/")[0], 16)] += n
    for (source, target), n in recording.edges.items():
        pc, fp = (int(part, 16) for part in source.split(b"/"))
        dst, next_fp = (int(part, 16) for part in target.split(b"/"))
        if (fp == next_fp and dst < 1 << 39 and not (pc | dst) & 3
                and 4 <= dst - pc <= 48 and pc >> 12 == dst >> 12):
            candidates[pc, dst] += n
    # Include all other exits and missing edges in the denominator. Avoid
    # top128's selection bias by requiring complete translation rows.
    ranked = sorted(pair for pair, n in candidates.items()
                    if n >= 256 and 100 * n >= 95 * entries[pair[0]])
    ranked.sort(key=candidates.get, reverse=True)
    return ",".join(f"{pc:x}+{(dst - pc) // 4}" for pc, dst in ranked[:256])


def memory_sample(data, windows, memory):
    if len(data) != 13:
        raise ValueError("invalid memory sample")
    timestamp, port, pc, op, width, stage, kind, region, lo, hi, epoch, prot, page = data
    timestamp, port, width, epoch, prot = map(int, (timestamp, port, width, epoch, prot))
    pc, lo, hi, page = (int(n, 16) for n in (pc, lo, hi, page))
    if (op not in (b"r", b"w") or stage not in (b"lookup", b"access") or
            width not in (1, 2, 4, 8, 16) or (hi and not lo <= page < hi)):
        raise ValueError("invalid memory access")
    if windows and not any(a <= timestamp < b for a, b in windows):
        return
    memory["sites"][pc, op.decode(), width] += 1
    memory["regions"][kind.decode(), region.decode(), prot] += 1
    memory["mappings"][lo, hi, epoch] += 1
    memory["stages"][stage] += 1


def show_spans(args):
    # Include only entire samples. A counter delta cannot be divided
    # reliably when an interaction begins halfway through a quantum.
    windows = sorted(args.interval_us)
    if any(start >= end for start, end in windows) or any(
            a[1] > b[0] for a, b in zip(windows, windows[1:])):
        sys.exit("Expected nonempty, non-overlapping intervals")
    totals, last, samples = {}, {}, {}
    with args.log.open("rb") as log:
        for line_no, line in enumerate(log, 1):
            if not line.startswith((b"ur2b1 ", b"ur2m1 ")):
                continue
            try:
                _, kind, pid, name, *data = line.split()
                pid, name = int(pid), name.decode()
                if (args.pid is not None and pid != args.pid) or (args.name and name != args.name):
                    continue
                if line.startswith(b"ur2m1 "):
                    if kind != b"site":
                        raise ValueError("invalid memory record")
                    key = pid, name
                    if key not in samples:
                        samples[key] = {k: Counter() for k in ("sites", "regions", "mappings", "stages")}
                    memory_sample(data, windows, samples[key])
                    continue
                if kind != b"span" or len(data) != 17:
                    raise ValueError("invalid span record")
                start, end = map(int, data[:2])
                lo, hi = (int(v, 16) for v in data[2:4])
                values = list(map(int, data[4:]))
                key = (pid, name, lo, hi)
                if (start < last.get(key, 0) or end < start or lo >= hi or min(values) < 0
                        or values[0] > values[1] or values[6] > values[3]):
                    raise ValueError("inconsistent span counts or times")
                last[key] = end
                if windows and not any(a <= start and end <= b for a, b in windows):
                    continue
                if values[-1]:
                    raise ValueError("incomplete block decode")
                row = totals.setdefault(key, [0] * 14)
                row[0] += end - start
                for i, value in enumerate(values, 1):
                    row[i] += value
            except ValueError as error:
                sys.exit(f"line {line_no}: {error}")
    if not totals:
        sys.exit("No complete span intervals for this selection")
    print("Weighted emitted bodies only. Entry hits need not be calls. "
          "Memory IR and state operands can overlap. Slow counts are callback visits.")
    for (pid, name, lo, hi), row in sorted(totals.items()):
        us, hits, blocks, arm, x64, loads, stores, memory, table, reads, sr, writes, sw, _ = row
        print(f"{pid} {name} {lo:x}-{hi:x} us={us} hits={hits} blocks={blocks} "
              f"arm={arm} x64={x64} state_r={loads} state_w={stores} "
              f"memory_ir={memory} table={table} slow_r={sr}/{reads} slow_w={sw}/{writes}")
        if hits and arm and x64:
            print(f"  per hit arm={arm/hits:.1f} x64={x64/hits:.1f} "
                  f"x64/arm={x64/arm:.2f} memory_ir/x64={memory/x64:.2%}")

    for (pid, name), memory in sorted(samples.items()):
        stages = memory["stages"]
        if not stages:
            continue
        print(f"{pid} {name} sampled table IPs (CPU samples, not access counts) "
              f"lookup={stages[b'lookup']} access={stages[b'access']}")
        for (kind, region, prot), count in memory["regions"].most_common(args.top):
            print(f"  region={kind}/{region} prot={prot} samples={count}")
        for (lo, hi, epoch), count in memory["mappings"].most_common(args.top):
            if hi:
                print(f"  mapping={lo:x}-{hi:x} epoch={epoch} samples={count}")
        for (pc, op, width), count in memory["sites"].most_common(args.top):
            print(f"  site={pc:x} {op}{width} samples={count}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("log", type=Path)
    parser.add_argument("--pid", type=int)
    parser.add_argument("--name")
    parser.add_argument("--top", type=int, default=10)
    parser.add_argument("--paths", action="store_true",
                        help="emit CIDER_COUNTED_PATHS for one full counter session")
    parser.add_argument("--spans", action="store_true",
                        help="summarize UNROSETTA2_PROFILE_COUNTS=span=LO-HI records")
    parser.add_argument("--interval-us", type=int, nargs=2, action="append", default=[],
                        help="include span deltas fully inside these monotonic timestamps (repeatable)")
    args = parser.parse_args()
    if args.spans and args.paths or args.interval_us and not args.spans:
        parser.error("use --interval-us with --spans and without --paths")
    if args.top < 0:
        parser.error("--top must be nonnegative")
    if args.spans:
        return show_spans(args)
    current = {}
    with args.log.open("rb") as log:
        for line_no, line in enumerate(log, 1):
            if not line.startswith(b"ur2c1 "):
                continue
            try:
                _, kind, pid, name, time, *values = line.split()
                if not re.fullmatch(rb"[a-zA-Z0-9._-]{1,127}", name):
                    raise ValueError("invalid executable name")
                pid, name, time = int(pid), name.decode(), int(time)
                if (args.pid is not None and pid != args.pid) or (args.name and name != args.name):
                    continue
                key = pid, name
                if kind == b"begin" and values in ([b"all"], [b"top128"]):
                    if args.paths and (current or values != [b"all"]):
                        raise ValueError("--paths requires one session with UNROSETTA2_PROFILE_BLOCKS=1")
                    if key in current:
                        current[key].show(pid, name, args.top)
                    current[key] = Recording(time, values[0].decode())
                elif key in current:
                    current[key].add(kind.decode("ascii"), time, values)
                else:
                    raise ValueError("missing begin record")
            except ValueError as error:
                sys.exit(f"invalid ur2c1 record at line {line_no} ({error})")
    if not current:
        sys.exit("No matching counter sessions. Check the private split-table JIT, "
                 "image selection and UNROSETTA2_PROFILE_COUNTS=1.")
    if args.paths:
        recording, = current.values()
        if recording.pending or not recording.totals:
            sys.exit("Incomplete counter batch for --paths")
        print(path_hints(recording))
        return
    for key, recording in sorted(current.items()):
        recording.show(*key, args.top)
    print("Only completed deltas are included. A killed process can lose its final interval.")
    print("Blocks merge guest PC/FPCR across retranslations. Edges connect consecutive counted "
          "body entries within a JIT run. The first two successor translations get slots. "
          "Coverage is by traversals, not distinct control-flow edges.")
    print("Table attempts include faults. Fused pairs/groups, exclusive and atomic emitters, "
          "native and interpreter work are excluded. BR/BLR covers only private inline probes "
          "past the budget check, excluding RET and dispatcher lookups.")


if __name__ == "__main__":
    main()
