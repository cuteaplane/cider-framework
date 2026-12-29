#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build a private pretranslation list from ur2p1 profiles and a read-only arm64e DSC.

Collect with UNROSETTA2_PROFILE_BLOCKS=1. Use one log per run of the same DSC.
For example, run hotlist.py --dsc /path/to/dyld_shared_cache_arm64e --name Finder
--report p5.log > finder.list. Use the list in a separate, unprofiled run.
Older logs lack a firmware UUID. Supply the original cache to bind each sampled
PC to the image index, image-relative offset, LC_UUID and SHA-256 of its page.
Only the runtime validates eligibility against the installed guest mappings.

Samples measure CPU residency. The report sums the first observed compile
cost per process for sampled entries, and excludes ambiguous FPCRs and
inherited entries without a matching local compilation.

For cold interactions, use --first-compile-pid HOST_PID on one complete log.
This mode ranks first observed block translations by elapsed time, including
blocks with no JIT samples. Window bounds apply to completion timestamps.
"""

import argparse
import bisect
import collections
import dataclasses
import functools
import gzip
import hashlib
from itertools import islice
from operator import itemgetter
from pathlib import Path
import re
import struct
import sys

PAGE = 16384
MAGIC = b"dyld_v1  arm64e\0"
FPCR_MASK = 0x07C80000  # Dynarmic A64 LocationDescriptor::fpcr_mask


@dataclasses.dataclass
class Observation:
    samples: int = 0
    earliest: int = 1 << 64
    max_offset: int = 0
    fpcr: int | None = None
    first_ns: int = 0
    hot_size: int = 0


@dataclasses.dataclass
class Hot:
    samples: int = 0
    processes: set = dataclasses.field(default_factory=set)
    logs: set = dataclasses.field(default_factory=set)
    first_ns: int = 0
    hot_size: int = 0


def records(path, names, blocks, legacy, uuid):
    """Reconstruct reset generations independently in both streaming passes."""
    generation = collections.Counter()
    opener = gzip.open if path.suffix == ".gz" else open
    label = "block" if blocks else "sample"
    with opener(path, "rt", errors="replace") as stream:
        for line in stream:
            try:
                if legacy:
                    if not line.startswith("hotpc27 "):
                        continue
                    _, name, time, inside, port, pc, offset = line.split()
                    if not names or name in names:
                        yield (0, name, 0, int(pc, 16)), int(time), None, int(offset, 16), 0
                    continue
                if not line.startswith("ur2p1 "):
                    continue
                _, kind, pid, name, time, *rest = line.split()
                if (names and name not in names) or int(pid) <= 0:
                    continue
                if kind == "cache":
                    if len(rest) != 1 or rest[0].replace("-", "").lower() != uuid:
                        raise RuntimeError("profile cache UUID does not match the supplied DSC")
                    continue
                key = (int(pid), name)
                if kind in ("reset", "fork"):
                    generation[key] += 1
                if kind != label:
                    continue
                if blocks:
                    pc, fpcr, host, size, ns = rest
                    fpcr, size, ns = int(fpcr, 16), int(size), int(ns)
                    if fpcr < 0 or fpcr & ~FPCR_MASK or int(host, 16) <= 0 or size <= 0 or ns < 0:
                        continue
                else:
                    port, where, pc, offset = rest
                    if where != "jit" or int(port) < 0 or int(offset, 16) < 0:
                        continue
                    fpcr, size, ns = None, int(offset, 16), 0
                yield (*key, generation[key], int(pc, 16)), int(time), fpcr, size, ns
            except ValueError:
                continue  # incomplete/interleaved log line


def collect(paths, names, cache, legacy_fpcr=None):
    # Keep only sampled PCs in memory. A desktop block trace can contain
    # millions of entries. A sample has no FPCR, so never guess between keys.
    hot = collections.defaultdict(Hot)
    for index, path in enumerate(paths):
        seen = collections.defaultdict(Observation)
        legacy = legacy_fpcr is not None
        for key, time, _, offset, _ in records(path, names, False, legacy, cache.uuid):
            if cache.base <= key[-1] < cache.end and key[-1] % 4 == 0 and time >= 0:
                obs = seen[key]
                obs.samples += 1
                obs.earliest = min(obs.earliest, time)
                obs.max_offset = max(obs.max_offset, offset)
        if not legacy:
            for key, time, fpcr, size, ns in records(path, names, True, False, cache.uuid):
                obs = seen.get(key)
                if obs is None or time < 0:
                    continue
                if time > obs.earliest or obs.fpcr not in (None, fpcr) or obs.max_offset >= size:
                    obs.fpcr = -1
                elif obs.fpcr is None:
                    obs.fpcr, obs.first_ns, obs.hot_size = fpcr, ns, size
        for (pid, name, generation, pc), obs in seen.items():
            fpcr = legacy_fpcr if legacy else obs.fpcr
            if fpcr is None or fpcr < 0:
                continue
            item = hot[pc, fpcr]
            process = (index, pid, name)
            if process not in item.processes:
                item.first_ns += obs.first_ns
            item.samples += obs.samples
            item.processes.add(process)
            item.logs.add(index)
            item.hot_size = max(item.hot_size, obs.hot_size)
    return hot


def first_compiles(path, names, cache, pid, start, end):
    # Keep earlier translations in view even when ranking a late gesture.
    # A recompile after eviction is not new work for a cold-start list.
    first = {}
    for (owner, _, _, pc), time, fpcr, size, ns in records(path, names, True, False, cache.uuid):
        if owner != pid or not 0 <= time < end or pc % 4 or not cache.base <= pc < cache.end:
            continue
        key = pc, fpcr
        if key not in first or time < first[key][0]:
            first[key] = time, ns, size

    def priority(key):
        time, ns, _ = first[key]
        return -ns, time, key

    eligible = (key for key, row in first.items() if row[0] >= start)
    for key in sorted(eligible, key=priority):
        yield key, first[key]


def sampled(stats, rank):
    def priority(key):
        h = stats[key]
        score = {"samples": h.samples, "processes": len(h.processes), "compile": h.first_ns}
        return -score[rank], -h.samples, key

    for key in sorted(stats, key=priority):
        h = stats[key]
        yield key, (h.samples, len(h.processes), len(h.logs), h.first_ns, h.hot_size)


def read_at(path, offset, n):
    with path.open("rb") as f:
        f.seek(offset)
        data = f.read(n)
    if len(data) != n:
        raise ValueError(f"short DSC read in {path.name}")
    return data


def bounded(code):
    """Mirror pretranslate.cpp's conservative stop set. The JIT checks again."""
    for i in range(0, min(len(code), 64 * 4) - 3, 4):
        op, = struct.unpack_from("<I", code, i)
        if ((op & 0x7c000000) in (0x14000000, 0x34000000) or
                (op & 0xff000010) == 0x54000000 or
                (op & 0xfffffc1f) in (0xd61f0000, 0xd63f0000, 0xd65f0000) or
                (op & 0xffe0001f) == 0xd4000001):
            return True
    return False


class Cache:
    """Modern slide-zero split DSC only, consistent with pretranslate.cpp."""

    def __init__(self, path):
        h = read_at(path, 0, PAGE)
        self.uuid = h[88:104].hex()
        self.base, size = struct.unpack_from("<QQ", h, 0xe0)
        self.end = self.base + size
        sub, n = struct.unpack_from("<II", h, 0x188)
        images, count = struct.unpack_from("<II", h, 0x1c0)
        if (h[:16] != MAGIC or not 0 < n <= 256 or not 0 < count <= 65536 or
                not 0 < self.base < self.end <= 1 << 39):
            raise ValueError("expected modern arm64e split cache")
        self.files = []
        for uid, delta, raw in struct.iter_unpack("<16sQ32s", read_at(path, sub, n * 56)):
            suffix = raw.split(b"\0", 1)[0].decode("ascii")
            if not re.fullmatch(r"\.[0-9]+(?:\.[A-Za-z0-9]+)?", suffix):
                raise ValueError("invalid subcache suffix")
            self.files.append((self.base + delta, path.with_name(path.name + suffix), uid))
        self.files.sort()
        self.images = sorted((addr, i) for i, (addr,) in enumerate(
            struct.iter_unpack("<Q24x", read_at(path, images, count * 32))))

    @functools.lru_cache(maxsize=256)
    def mapping(self, index):
        base, path, uid = self.files[index]
        header = read_at(path, 0, PAGE)
        if header[:16] != MAGIC or header[88:104] != uid:
            raise ValueError(f"wrong subcache {path.name}")
        table, count = struct.unpack_from("<II", header, 0x138)
        if not count or table + 56 > PAGE:
            return None
        addr, size, off, maximum, initial = struct.unpack_from("<QQQ24xII", header, table)
        if addr == base and off == 0 and maximum == initial == 5:
            return path, base, base + size
        return None

    @functools.lru_cache(maxsize=512)
    def image(self, path, offset):
        h = read_at(path, offset, 32)
        magic, cpu, subtype, kind, count, size = struct.unpack_from("<6I", h)
        if (magic != 0xfeedfacf or cpu != 0x100000c or subtype & 0xffffff != 2 or
                kind != 6 or count > 512 or size > 65536):
            return None
        cmds = read_at(path, offset + 32, size)
        pos = 0
        uid = start = end = None
        for _ in range(count):
            cmd, length = struct.unpack_from("<II", cmds, pos)
            if length < 8 or pos + length > size:
                raise ValueError("invalid load command")
            if cmd == 0x1b and length == 24:
                uid = cmds[pos + 8:pos + 24].hex()
            if cmd == 0x19 and length >= 72 and cmds[pos + 8:pos + 15] == b"__TEXT\0":
                sections, = struct.unpack_from("<I", cmds, pos + 64)
                if 72 + 80 * sections > length:
                    raise ValueError("invalid section count")
                for i in range(sections):
                    s = pos + 72 + i * 80
                    if cmds[s:s + 7] == b"__text\0":
                        start, extent = struct.unpack_from("<QQ", cmds, s + 32)
                        end = start + extent
            pos += length
        if uid and start and end:
            return uid, start, end
        return None

    def entry(self, pc, fpcr, *, require_bound=False):
        return self._entry(pc, fpcr, require_bound, None)

    def _entry(self, pc, fpcr, require_bound, pages):
        j = bisect.bisect_right(self.files, pc, key=itemgetter(0)) - 1
        i = bisect.bisect_right(self.images, pc, key=itemgetter(0)) - 1
        if min(i, j) < 0 or not (span := self.mapping(j)):
            return None
        path, base, limit = span
        addr, ordinal = self.images[i]
        page = pc & -PAGE
        if not (base <= addr <= pc and page + PAGE <= limit):
            return None
        image = self.image(path, addr - base)
        if not image or not image[1] <= pc < image[2]:
            return None
        offset = page - base
        hit = pages.get((path, offset)) if pages is not None else None
        data = hit[0] if hit else read_at(path, offset, PAGE)
        if require_bound and not bounded(memoryview(data)[pc - page:image[2] - page]):
            return None
        digest = hit[1] if hit else hashlib.sha256(data).hexdigest()
        if pages is not None and not hit:
            pages[path, offset] = data, digest
        return f"{pc:x} {fpcr:x} {ordinal} {pc - addr:x} {image[0]} {digest}"

    def select(self, candidates, limit, *, require_bound=False):
        # Never look ahead beyond the remaining quota. Refill after skips,
        # keeping bytes only for repeated pages (at most 128 x 16 KiB).
        candidates = iter(candidates)
        while batch := list(islice(candidates, limit)):
            counts = collections.Counter(key[0] & -PAGE for key, _ in batch)
            pages = {}
            for key, fields in batch:
                shared = pages if counts[key[0] & -PAGE] > 1 else None
                line = self._entry(*key, require_bound, shared)
                if line:
                    yield line, key, fields
                    limit -= 1

    def select_sorted(self, candidates):
        """Check a PC-ordered census, retaining at most one code page."""
        pages = {}
        previous = None
        for key, fields in candidates:
            page = key[0] & -PAGE
            if page != previous:
                pages.clear()
                previous = page
            line = self._entry(*key, True, pages)
            if line:
                yield line, key, fields


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dsc", type=Path, required=True, help="main dyld_shared_cache_arm64e")
    ap.add_argument("--name", action="append", help="exact process name, repeatable")
    ap.add_argument("--limit", type=int, default=64)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--rank", choices=("samples", "compile", "processes"), default="samples")
    mode.add_argument("--first-compile-pid", type=int,
                      help="rank first translations in one host PID, including unsampled blocks")
    ap.add_argument("--start-us", type=int, help="inclusive monotonic start for first compilations")
    ap.add_argument("--end-us", type=int, help="exclusive monotonic end for first compilations")
    ap.add_argument("--legacy-fpcr", type=lambda s: int(s, 0),
                    help="historical hotpc27 only, explicitly assume this FPCR")
    ap.add_argument("--report", action="store_true", help="write selected statistics to stderr")
    ap.add_argument("logs", nargs="+", type=Path, help="one text or .gz log per run")
    args = ap.parse_args()
    if not 1 <= args.limit <= 256 or (args.legacy_fpcr or 0) & ~FPCR_MASK:
        ap.error("limit must be 1..256 and FPCR must be a Dynarmic descriptor FPCR")
    cold = args.first_compile_pid is not None
    start = 0 if args.start_us is None else args.start_us
    end = 1 << 64 if args.end_us is None else args.end_us
    if cold:
        if len(args.logs) != 1 or args.first_compile_pid <= 0 or args.legacy_fpcr is not None:
            ap.error("--first-compile-pid requires a positive host PID and one ur2p1 log")
        if not 0 <= start < end:
            ap.error("expected 0 <= start-us < end-us")
    elif args.start_us is not None or args.end_us is not None:
        ap.error("time bounds require --first-compile-pid")
    if args.legacy_fpcr is not None:
        print(f"hotpc27 has no FPCR or compile records. Assuming FPCR={args.legacy_fpcr:#x}",
              file=sys.stderr)
    cache = Cache(args.dsc)
    if cold:
        candidates = first_compiles(args.logs[0], args.name, cache, args.first_compile_pid, start, end)
    else:
        candidates = sampled(collect(args.logs, args.name, cache, args.legacy_fpcr), args.rank)

    entries = []
    if args.report:
        print("pc fpcr end_us first_compile_ns hot_bytes" if cold else
              "pc fpcr samples processes logs first_compile_ns_sum max_hot_bytes", file=sys.stderr)
    for line, key, fields in cache.select(candidates, args.limit, require_bound=cold):
        entries.append(line)
        if args.report:
            print(f"{key[0]:x} {key[1]:x}", *fields, file=sys.stderr)
    if not entries:
        ap.error("no eligible first compilations in DSC __text" if cold else
                 "no eligible samples with matching block records and DSC __text")
    print("ur2-aot-v1", cache.uuid, f"{cache.base:x}", len(entries))
    print(*entries, sep="\n")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, RuntimeError, struct.error) as exc:
        sys.exit(f"hotlist: {exc}")
