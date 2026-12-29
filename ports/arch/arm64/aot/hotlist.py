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
"""

import argparse
import bisect
import collections
import dataclasses
import functools
import gzip
import hashlib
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


def read_at(path, offset, n):
    with path.open("rb") as f:
        f.seek(offset)
        data = f.read(n)
    if len(data) != n:
        raise ValueError(f"short DSC read in {path.name}")
    return data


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

    def entry(self, pc, fpcr):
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
        digest = hashlib.sha256(read_at(path, page - base, PAGE)).hexdigest()
        return f"{pc:x} {fpcr:x} {ordinal} {pc - addr:x} {image[0]} {digest}"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dsc", type=Path, required=True, help="main dyld_shared_cache_arm64e")
    ap.add_argument("--name", action="append", help="exact process name, repeatable")
    ap.add_argument("--limit", type=int, default=64)
    ap.add_argument("--rank", choices=("samples", "compile", "processes"), default="samples")
    ap.add_argument("--legacy-fpcr", type=lambda s: int(s, 0),
                    help="historical hotpc27 only, explicitly assume this FPCR")
    ap.add_argument("--report", action="store_true", help="write selected statistics to stderr")
    ap.add_argument("logs", nargs="+", type=Path, help="one text or .gz log per run")
    args = ap.parse_args()
    if not 1 <= args.limit <= 256 or (args.legacy_fpcr or 0) & ~FPCR_MASK:
        ap.error("limit must be 1..256 and FPCR must be a Dynarmic descriptor FPCR")
    if args.legacy_fpcr is not None:
        print(f"hotpc27 has no FPCR or compile records. Assuming FPCR={args.legacy_fpcr:#x}",
              file=sys.stderr)
    cache = Cache(args.dsc)
    stats = collect(args.logs, args.name, cache, args.legacy_fpcr)

    def priority(key):
        h = stats[key]
        score = {"samples": h.samples, "processes": len(h.processes), "compile": h.first_ns}
        return -score[args.rank], -h.samples, key

    entries = []
    if args.report:
        print("pc fpcr samples processes logs first_compile_ns_sum max_hot_bytes", file=sys.stderr)
    for key in sorted(stats, key=priority):
        line = cache.entry(*key)
        if not line:
            continue
        entries.append(line)
        if args.report:
            h = stats[key]
            print(f"{key[0]:x} {key[1]:x}", h.samples, len(h.processes), len(h.logs),
                  h.first_ns, h.hot_size, file=sys.stderr)
        if len(entries) == args.limit:
            break
    if not entries:
        ap.error("no eligible samples with matching block records and DSC __text")
    print("ur2-aot-v1", cache.uuid, f"{cache.base:x}", len(entries))
    print(*entries, sep="\n")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, RuntimeError, struct.error) as exc:
        sys.exit(f"hotlist: {exc}")
