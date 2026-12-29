#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Report execution-thread CPU samples and repeated Dynarmic compiles offline.

  unrosetta2-profile.py boot.log.gz --dsc /path/to/dyld_shared_cache_arm64e
  unrosetta2-profile.py boot.log --name Finder --thread 4099 --start-us 54121119000 --end-us 54132808000
  unrosetta2-profile.py - --pid 123 --host-pc 7f001234 --at-us 54124000000 --json

Use one session per input. Only ur2p1 records are consumed. Per-process
hotspots use sample records, including inherited blocks after fork. Repeated
compiles and host mappings require UNROSETTA2_PROFILE_BLOCKS at capture time.
No live process inspection, firmware discovery or storage of unrelated stderr.
"""

import argparse
from array import array
from bisect import bisect_right
from collections import Counter, defaultdict
from contextlib import ExitStack
from functools import lru_cache
import gzip
from heapq import nlargest
import json
import os
from pathlib import Path
import re
import struct
import sys
from uuid import UUID


KINDS = ("jit", "compile", "engine", "bridge", "outside")
TAGS = (b"block", b"sample", b"reset", b"lost", b"error", b"fork", b"cache")
LIMIT = 1 << 64


def checked(condition):
    if not condition:
        raise ValueError("invalid or unsupported shared cache data")


def string(fd, pos, length):
    raw = os.pread(fd, min(length, 1024), pos)
    end = raw.find(b"\0")
    if end < 0:
        return ""
    value = raw[:end].decode("utf-8", "replace")
    return value if value.isprintable() else ""


def unpack(fd, fmt, pos):
    return struct.unpack(fmt, os.pread(fd, struct.calcsize(fmt), pos))


def function_starts(data, base, end):
    """LC_FUNCTION_STARTS is a zero-terminated list of ULEB128 deltas."""
    result = array("Q")
    delta = shift = 0
    for byte in data:
        delta |= (byte & 127) << shift
        if byte & 128:
            shift += 7
            checked(shift < 64)
        elif delta:
            base += delta
            checked(base < end)
            result.append(base)
            delta = shift = 0
        else:
            return result
    raise ValueError("unterminated function starts")


class Cache:
    """Modern arm64e DSC, at Cider's slide zero. Read only referenced subcaches."""

    def __init__(self, path, stack):
        self.mappings = {}
        self.images = {}
        self.incomplete = set()
        main = self.open_part(path, stack)
        self.uuid = str(UUID(bytes=os.pread(main, 16, 0x58))).upper()
        checked(unpack(main, "<I", 16)[0] >= 0x1c8)
        offset, count = unpack(main, "<II", 0x188)
        checked(count <= 256)
        for i in range(count):
            expected, suffix = unpack(main, "<16s8x32s", offset + 56 * i)
            suffix = suffix.partition(b"\0")[0].decode("ascii")
            checked(re.fullmatch(r"\.[.a-zA-Z0-9_-]+", suffix))
            part = self.open_part(path.with_name(path.name + suffix), stack)
            checked(os.pread(part, 16, 0x58) == expected)
        self.bases = sorted(self.mappings)
        for a, b in zip(self.bases, self.bases[1:]):
            checked(self.mappings[a][0] <= b)
        offset, count = unpack(main, "<II", 0x1c0)
        checked(0 < count <= 100000)
        for i in range(count):
            addr, pos = unpack(main, "<Q16xI4x", offset + 32 * i)
            name = string(main, pos, 1024).rsplit("/", 1)[-1]
            checked(name)
            self.images.setdefault(addr, name)
        self.addresses = sorted(self.images)

    def open_part(self, path, stack):
        fd = stack.enter_context(path.open("rb")).fileno()
        size_on_disk = os.fstat(fd).st_size
        magic = os.pread(fd, 16, 0)
        checked(magic.startswith(b"dyld_v1") and b"arm64" in magic)
        offset, count = unpack(fd, "<II", 16)
        checked(0 < count <= 4096)
        for i in range(count):
            addr, size, pos, prot = unpack(fd, "<QQQ4xI", offset + 32 * i)
            checked(size and pos + size <= size_on_disk and addr not in self.mappings)
            self.mappings[addr] = (addr + size, fd, pos - addr, prot)
        return fd

    def executable(self, pc):
        i = bisect_right(self.bases, pc) - 1
        if i < 0:
            return False
        end, _, _, prot = self.mappings[self.bases[i]]
        return pc < end and bool(prot & 4)

    def locate(self, addr, size):
        i = bisect_right(self.bases, addr) - 1
        checked(i >= 0)
        end, fd, delta, _ = self.mappings[self.bases[i]]
        checked(addr + size <= end)
        return fd, addr + delta

    def read(self, addr, size):
        fd, pos = self.locate(addr, size)
        result = os.pread(fd, size, pos)
        checked(len(result) == size)
        return result

    @lru_cache(maxsize=None)
    def commands(self, base):
        try:
            magic, count, size = struct.unpack_from("<I12xII", self.read(base, 32))
            checked(magic == 0xfeedfacf and size <= 1 << 20)
            data = self.read(base + 32, size)
            pos = 0
            end = link = 0
            text = starts = symbols = None
            for _ in range(count):
                cmd, length = struct.unpack_from("<II", data, pos)
                checked(8 <= length <= size - pos)
                if cmd == 0x19:  # LC_SEGMENT_64
                    checked(length >= 72)
                    seg, va, span, off = struct.unpack_from("<16sQQQ", data, pos + 8)
                    if seg.rstrip(b"\0") == b"__LINKEDIT":
                        link = va - off
                    if seg.rstrip(b"\0") == b"__TEXT":
                        checked(va == base)
                        end = va + span
                        sections = struct.unpack_from("<I", data, pos + 64)[0]
                        checked(72 + sections * 80 <= length)
                        for i in range(sections):
                            name, addr, n = struct.unpack_from("<16s16xQQ", data, pos + 72 + i * 80)
                            if name.rstrip(b"\0") == b"__text":
                                checked(base <= addr <= addr + n <= end)
                                text = (addr, addr + n)
                elif cmd == 0x26:  # LC_FUNCTION_STARTS
                    checked(length >= 16)
                    starts = struct.unpack_from("<II", data, pos + 8)
                elif cmd == 2:  # LC_SYMTAB
                    checked(length >= 24)
                    symbols = struct.unpack_from("<IIII", data, pos + 8)
                pos += length
            checked(end > base)
            return end, text, link, starts, symbols
        except (ValueError, struct.error):
            self.incomplete.add(base)
            return 0, None, 0, None, None

    def image(self, pc):
        if not self.executable(pc):
            return None
        i = bisect_right(self.addresses, pc) - 1
        if i >= 0:
            base = self.addresses[i]
            end, text, *_ = self.commands(base)
            if pc < end and (text is None or text[0] <= pc < text[1]):
                return base
        return None

    @lru_cache(maxsize=16)
    def functions(self, base):
        end, _, link, starts, symbols = self.commands(base)
        offsets, names = (), {}
        try:
            if starts and link and starts[1]:
                pos, size = starts
                checked(size <= 16 << 20)
                offsets = function_starts(self.read(link + pos, size), base, end)
            if symbols and link:
                pos, count, strings, length = symbols
                checked(count <= 2000000)
                table = self.read(link + pos, count * 16)
                fd, start = self.locate(link + strings, length)
                for ix, kind, addr in struct.iter_unpack("<IB3xQ", table):
                    # Non-debug N_SECT entries. A preceding unrelated symbol
                    # must not supply the name for a stripped function.
                    if kind & 0xee == 0x0e and base <= addr < end and ix < length:
                        names.setdefault(addr, (fd, start + ix, length - ix))
        except (ValueError, struct.error):
            self.incomplete.add(base)
        return offsets, names

    @lru_cache(maxsize=32768)
    def describe(self, pc):
        base = self.image(pc)
        if base is None:
            return None, None, None
        starts, names = self.functions(base)
        i = bisect_right(starts, pc) - 1
        start = starts[i] if i >= 0 else None
        text = self.commands(base)[1]
        if text and start is not None and start < text[0]:
            start = None
        if start is None and pc in names:
            start = pc
        symbol = string(*names[start]) if start in names else None
        return self.images[base], start, symbol or None


def describe(cache, pc):
    return cache.describe(pc) if cache else (None, None, None)


def location(cache, pc):
    module, start, symbol = describe(cache, pc)
    base = cache.image(pc) if cache else None
    return dict(guest_pc=hex(pc), dsc_executable=cache.executable(pc) if cache else None,
                module=module, image_offset=hex(pc - base) if base is not None else None,
                function=hex(start) if start is not None else None, symbol=symbol)


def number(value, base=10):
    if not value or len(value) > 20 or (base == 10 and not value.isdigit()):
        raise ValueError
    if base == 16 and not re.fullmatch(rb"[0-9a-fA-F]+", value):
        raise ValueError
    result = int(value, base)
    if result >= LIMIT:
        raise ValueError
    return result


def record(fields):
    tag = fields[1]
    if tag == b"block":
        _, _, pid, name, us, pc, fpcr, begin, size, ns = fields
        args = number(pc, 16), number(fpcr, 16), number(begin, 16), number(size), number(ns)
        if args[1] >= 1 << 32 or not args[3] or args[2] + args[3] > LIMIT:
            raise ValueError
    elif tag == b"sample":
        _, _, pid, name, us, tid, kind, pc, offset = fields
        kind = kind.decode("ascii")
        args = number(tid), kind, number(pc, 16), number(offset, 16)
        if kind not in KINDS or (kind != "jit" and args[3]):
            raise ValueError
    elif tag == b"cache":
        _, _, pid, name, us, uuid = fields
        args = (str(UUID(uuid.decode("ascii"))).upper(),)
    elif tag == b"error":
        _, _, pid, name, reason = fields
        if reason not in (b"signal-unavailable", b"timer-unavailable"):
            raise ValueError
        args = (reason.decode(),)
        us = None
    elif tag in (b"lost", b"fork"):
        _, _, pid, name, us, count = fields
        args = (number(count),)
    else:
        _, _, pid, name, us = fields
        args = ()
    # Match the producer's basename selection. Never echo paths or log fragments.
    pid = number(pid)
    if not 0 < pid < 1 << 32 or not re.fullmatch(rb"[A-Za-z0-9._-]{1,127}", name):
        raise ValueError
    return tag, pid, name.decode("ascii"), number(us) if us is not None else None, args


def records(stream, counts, identities):
    for line in stream:
        if not line.startswith(b"ur2p1 "):
            continue
        fields = line.split()
        if len(fields) < 2 or fields[1] not in TAGS:
            continue
        try:
            row = record(fields)
        except ValueError:
            counts["malformed"] += 1
            continue
        counts[fields[1].decode()] += 1
        if fields[1] == b"cache":
            identities.add(row[-1][0])
            continue
        if fields[1] == b"lost":
            counts["dropped"] += row[-1][0]
        yield row


def percent(n, total):
    return round(100 * n / total, 3) if total else None


def distribution(kinds):
    total = sum(kinds.values())
    return dict(samples=total, cpu_ms_est=total, kinds={k: kinds[k] for k in KINDS})


def focus(module, symbol):
    """Symbol hints only. Never classify an entire module as replaceable."""
    name = (symbol or "").lstrip("_").split("$", 1)[0]
    if module and module.startswith("libobjc"):
        yield "objc"
        if name.startswith("objc_msgSend"):
            yield "objc_msgSend"
        if re.fullmatch(r"objc_(retain|release|autorelease|retainAutoreleasedReturnValue"
                        r"|autoreleaseReturnValue|retainAutoreleaseReturnValue)(_x[0-9]+)?", name):
            yield "objc_arc"
    if module in ("libsystem_platform.dylib", "libsystem_c.dylib"):
        name = name.removeprefix("platform_")
        if name in ("memmove", "memcpy", "memset", "bzero", "bcopy", "memcmp",
                    "memchr", "strlen", "strnlen", "strcmp", "strncmp"):
            yield "native_candidate"
            yield "candidate." + name
    if module == "libsystem_m.dylib" and re.fullmatch(r"(sin|cos|sqrt)f?", name):
        yield "native_candidate"
        yield "candidate." + name


class Process:
    def __init__(self):
        self.threads = defaultdict(Counter)
        self.kinds = Counter()
        self.pcs = Counter()
        self.blocks = self.ns = self.size = self.resets = self.dropped = 0
        self.parents = Counter()
        self.first, self.last = LIMIT, 0

    def report(self, cache, top):
        modules, functions, hints = Counter(), Counter(), Counter()
        named = resolved = dsc = 0
        for pc in sorted(self.pcs):
            count = self.pcs[pc]
            module, addr, symbol = describe(cache, pc)
            modules[module] += count
            if cache and cache.executable(pc):
                dsc += count
            if addr is not None:
                functions[module, addr, symbol] += count
                resolved += count
            if symbol:
                named += count
            for key in focus(module, symbol):
                hints[key] += count
        total, jit = sum(self.kinds.values()), self.kinds["jit"]
        if jit > modules[None]:
            for key in ("objc", "objc_msgSend", "objc_arc", "native_candidate"):
                hints.setdefault(key, 0)

        def share(n):
            return dict(samples=n, pct_all=percent(n, total), pct_jit=percent(n, jit))

        return dict(
            **distribution(self.kinds), first_us=self.first, last_us=self.last,
            dropped=self.dropped, fork_parents=dict(self.parents),
            blocks=self.blocks, compile_ns=self.ns, hot_bytes=self.size, resets=self.resets,
            threads=[dict(guest_thread=t, **distribution(c))
                     for t, c in sorted(self.threads.items(), key=lambda item: -sum(item[1].values()))],
            coverage=dict(dsc_executable=dsc, dsc_unattributed=dsc - (jit - modules[None]),
                          module=jit - modules[None], function=resolved, symbol=named),
            focus={k: share(v) for k, v in sorted(hints.items())},
            modules=[dict(module=m, **share(n)) for m, n in modules.most_common(top)],
            functions=[dict(module=m, function=hex(a), symbol=s, **share(n))
                       for (m, a, s), n in functions.most_common(top)],
            pcs=[dict(**location(cache, pc), **share(n)) for pc, n in self.pcs.most_common(top)])


class Compiles:
    """One compact entry per (PC, FPCR), independent of reset and host address."""

    __slots__ = ("seen", "blocks", "ns", "size", "cross_ns", "cross_size")

    def __init__(self):
        self.seen = self.blocks = self.ns = self.size = self.cross_ns = self.cross_size = 0

    def add(self, bit, size, ns):
        if self.seen and not self.seen & bit:
            self.cross_ns += ns
            self.cross_size += size
        self.seen |= bit
        self.blocks += 1
        self.ns += ns
        self.size += size

    def metrics(self):
        pids = self.seen.bit_count()
        return dict(blocks=self.blocks, compile_ns=self.ns, hot_bytes=self.size,
                    cross_blocks=pids - 1, cross_compile_ns=self.cross_ns,
                    cross_hot_bytes=self.cross_size, within_blocks=self.blocks - pids)


class BlockLog:
    # ~122 MiB for 4M events. Preserve input order within each key. Only
    # expand one bucket into Python objects at a time, with no temp files.
    event = struct.Struct("<QIIQQ")

    def __init__(self):
        self.buckets = [bytearray() for _ in range(64)]
        self.bits = {}

    def add(self, pid, pc, fpcr, size, ns):
        bucket = self.buckets[hash((pc, fpcr)) % len(self.buckets)]
        bucket.extend(self.event.pack(pc, fpcr, pid, size, ns))
        if pid not in self.bits:
            self.bits[pid] = 1 << len(self.bits)

    def aggregate(self, bucket):
        entries = {}
        for pc, fpcr, pid, size, ns in self.event.iter_unpack(bucket):
            key = pc, fpcr
            if key not in entries:
                entries[key] = Compiles()
            entries[key].add(self.bits[pid], size, ns)
        return entries

    def report(self, cache, top):
        fields = ("keys", "cross_keys", "blocks", "compile_ns", "hot_bytes", "cross_blocks",
                  "cross_compile_ns", "cross_hot_bytes", "within_blocks")
        groups = {s: dict.fromkeys(fields, 0) for s in ("dsc", "unverified")}
        costly, repeated = [], []
        while self.buckets:
            entries = self.aggregate(self.buckets.pop())
            for (pc, fpcr), c in entries.items():
                scope = "dsc" if cache and cache.executable(pc) else "unverified"
                totals = groups[scope]
                totals["keys"] += 1
                for key, value in c.metrics().items():
                    totals[key] += value
                if c.seen.bit_count() > 1:
                    totals["cross_keys"] += 1
                    repeated.append((c.cross_ns, pc, fpcr, c))
                costly.append((c.ns, pc, fpcr, c))
            costly = nlargest(top, costly)
            repeated = nlargest(top, repeated)
            del entries
        for totals in groups.values():
            totals["cross_pct"] = percent(totals["cross_blocks"], totals["blocks"])
            totals["cross_compile_pct"] = percent(totals["cross_compile_ns"], totals["compile_ns"])
        for group, rows in (("top_compile", costly), ("top_cross", repeated)):
            groups[group] = [dict(**location(cache, pc), fpcr=hex(fpcr), pids=c.seen.bit_count(),
                                  **c.metrics()) for _, pc, fpcr, c in rows]
        return groups


def lookup(rows, args, cache):
    # Keep only matching blocks. A reset or address reuse invalidates old
    # translations for this PID even if the image name has changed.
    matches = defaultdict(dict)
    previous = {}
    unordered = 0
    for tag, pid, name, us, data in rows:
        if tag not in (b"block", b"reset", b"fork") or (args.pid and pid not in args.pid) or us > args.at_us:
            continue
        if us < previous.get(pid, 0):
            unordered += 1
        previous[pid] = us
        if tag in (b"reset", b"fork"):
            matches.pop(pid, None)
            continue
        pc, fpcr, begin, size, ns = data
        end = begin + size
        active = matches[pid]
        for start in list(active):
            if start < end and active[start][0] > begin:
                del active[start]
        if args.name and name not in args.name:
            continue
        if args.host_pc is not None:
            if not begin <= args.host_pc < end:
                continue
        elif pc != args.guest_pc:
            continue
        active[begin] = (end, dict(pid=pid, name=name, time_us=us, fpcr=hex(fpcr),
                                   host_begin=hex(begin), host_end=hex(end), hot_size=size,
                                   offset=hex(args.host_pc - begin) if args.host_pc is not None else None,
                                   compile_ns=ns, **location(cache, pc)))
    result = dict(at_us=args.at_us if args.at_us < LIMIT else None,
                  out_of_order=unordered,
                  mappings=[row for active in matches.values() for _, row in active.values()])
    if args.guest_pc is not None:
        result["query"] = location(cache, args.guest_pc)
    else:
        result["query"] = dict(host_pc=hex(args.host_pc))
    return result


def profile(rows, args, cache):
    processes = defaultdict(Process)
    blocks = BlockLog()
    totals = Counter()
    errors = Counter()
    for tag, pid, name, us, data in rows:
        if (args.pid and pid not in args.pid) or (args.name and name not in args.name):
            continue
        if tag == b"error":
            errors[pid, name, data[0]] += 1
            continue
        if not args.start_us <= us < args.end_us:
            continue
        if tag == b"sample" and args.thread and data[0] not in args.thread:
            continue
        proc = processes[pid, name]
        proc.first = min(proc.first, us)
        proc.last = max(proc.last, us)
        if tag == b"sample":
            tid, kind, pc, _ = data
            proc.threads[tid][kind] += 1
            proc.kinds[kind] += 1
            totals[kind] += 1
            if kind == "jit":
                proc.pcs[pc] += 1
        elif tag == b"block":
            pc, fpcr, _, size, ns = data
            proc.blocks += 1
            proc.ns += ns
            proc.size += size
            blocks.add(pid, pc, fpcr, size, ns)
        elif tag == b"lost":
            proc.dropped += data[0]
        elif tag == b"fork":
            proc.parents[data[0]] += 1
        else:
            proc.resets += 1
    stats = blocks.report(cache, args.top)
    reports = [dict(pid=pid, name=name, **proc.report(cache, args.top))
               for (pid, name), proc in processes.items()]
    reports.sort(key=lambda p: (-p["samples"], -p["compile_ns"], p["pid"]))
    return dict(start_us=args.start_us, end_us=args.end_us if args.end_us < LIMIT else None,
                thread_filter=args.thread,
                summary=dict(**distribution(totals), dropped=sum(p.dropped for p in processes.values()),
                             setup_errors=sum(errors.values()), blocks=sum(p.blocks for p in processes.values()),
                             compile_ns=sum(p.ns for p in processes.values())), processes=reports,
                setup_errors=[dict(pid=pid, name=name, reason=reason, count=n)
                              for (pid, name, reason), n in errors.items()],
                compilation=stats)


def analyze(stream, args, cache):
    counts = dict.fromkeys((tag.decode() for tag in TAGS), 0)
    counts.update(dropped=0, malformed=0)
    identities = set()
    rows = records(stream, counts, identities)
    notes = []
    if args.host_pc is not None or args.guest_pc is not None:
        report = lookup(rows, args, cache)
        notes.append("Snapshot through at_us inclusive, in log order. Host ranges are half-open. "
                     "Guest PC is a block entry. Missing block/reset records can leave gaps or stale mappings.")
        if report["out_of_order"]:
            notes.append("Out-of-order block/reset timestamps within a PID. Snapshot may be stale.")
    else:
        report = profile(rows, args, cache)
        notes.extend([
            "Window [start_us, end_us) uses monotonic microseconds. Input counters precede filters.",
            "~1 ms execution-thread CPU per sample. Delivery can be delayed or lost. "
            "JIT samples identify guest block entries, not instruction or execution counts.",
            "Dropped counts use lost notification time. Setup errors lack timestamps and span the log. "
            "Guest thread 0 is unattributed.",
            "compile_ns sums monotonic wall time for translations ending in the window. "
            "No thread ID on blocks. Do not add compile_ns to sampled CPU.",
            "Cross counts the first observed compile in each additional host PID per (guest PC, FPCR) "
            "in log order. Within includes recompiles after reset. PID reuse is indistinguishable.",
            "Equal addresses may refer to unrelated code, especially outside DSC. "
            "Repeated compile costs do not establish code identity, cacheability or savings.",
            "DSC counts use executable mappings. Unattributed code including stubs can lie outside image text.",
            "Focus percentages use all samples and JIT samples in that process. "
            "ObjC subgroups overlap ObjC. Candidates are selected symbol hints only, "
            "excluding bridge samples. Unresolved names may hide candidates.",
        ])
        if not report["summary"]["samples"]:
            notes.append("No samples selected. Sampled CPU and hotspot shares are unavailable.")
        if not report["summary"]["blocks"]:
            notes.append("No blocks selected. Compilation coverage is unavailable.")
        if args.thread:
            notes.append(f"Thread filter {args.thread} applies only to samples. "
                         "Block events, dropped counts and errors remain process-wide.")
    if counts["fork"]:
        notes.append("Forked children may sample inherited JIT blocks without their own block records. "
                     "No parent mappings inferred.")
    if len(identities) > 1 or (cache and identities and cache.uuid not in identities):
        raise ValueError("mixed or mismatched DSC UUIDs")
    if cache:
        if not identities:
            notes.append("No cache UUID in log. Check the supplied cache matches the recording.")
        notes.append("Assumes a slide-zero DSC. "
                     "Function attribution uses nearest preceding start and exact symbol names, "
                     "so padding and adjacent code can affect attribution.")
        if cache.incomplete:
            notes.append(f"{len(cache.incomplete)} image(s) have unreadable metadata.")
    else:
        notes.append("No DSC. Module, function and candidate attribution unavailable. "
                     "Only unverified address matches can be counted.")
    if counts["malformed"]:
        notes.append("Malformed ur2p1 records skipped. Reports may be incomplete.")
    return dict(input=counts, dsc_uuid=cache.uuid if cache else next(iter(identities), None),
                notes=notes, **report)


def label(row):
    module = row.get("module") or ("[DSC unattributed]" if row.get("dsc_executable") else "?")
    return " ".join(filter(None, (row.get("guest_pc"), module, row.get("function"), row.get("symbol"))))


def ratios(row):
    def pct(value):
        return f"{value:6.2f}%" if value is not None else "    n/a"

    return f"{row['samples']:7d} {pct(row['pct_all'])} all {pct(row['pct_jit'])} jit"


def output(report, top):
    def fields(values):
        return " ".join(f"{k}={v}" for k, v in values.items() if v is not None)

    print("input", fields(report["input"]), "DSC", report["dsc_uuid"] or "none")
    if "mappings" in report:
        print("query", fields(report["query"]), "at_us", report["at_us"] if report["at_us"] is not None
              else "end", "matches", len(report["mappings"]))
        for row in report["mappings"]:
            print(" ", fields(row))
    else:
        summary = report["summary"]
        print(f"window [{report['start_us']}, {report['end_us'] or 'end'}) us",
              fields({k: v for k, v in summary.items() if k != "kinds"}))
        print("  samples", fields(summary["kinds"]))
        for error in report["setup_errors"]:
            print("  setup error", fields(error))
    for proc in report.get("processes", []):
        print(f"\n{proc['name']} pid={proc['pid']} samples={proc['samples']} "
              f"~{proc['cpu_ms_est']} ms CPU", fields(proc["kinds"]))
        print(f"  first_us={proc['first_us']} last_us={proc['last_us']} "
              f"blocks={proc['blocks']} compile_ns={proc['compile_ns']} "
              f"hot_bytes={proc['hot_bytes']} resets={proc['resets']} dropped={proc['dropped']}")
        if proc["fork_parents"]:
            print("  fork parents", fields(proc["fork_parents"]))
        for t in proc["threads"][:top]:
            print(f"  thread {t['guest_thread']} ~{t['cpu_ms_est']} ms", fields(t["kinds"]))
        if not proc["kinds"]["jit"]:
            continue
        print("  JIT coverage", fields(proc["coverage"]))
        for key, row in proc["focus"].items():
            print("  focus   ", ratios(row), key)
        for group in ("modules", "functions", "pcs"):
            for row in proc[group]:
                print(f"  {group:9}", ratios(row), label(row))
    if report.get("summary", {}).get("blocks"):
        print("\nTranslation wall time by (guest PC, FPCR)")
        stats = report["compilation"]
        for scope in ("dsc", "unverified"):
            print(" ", scope, fields(stats[scope]))
        for group in ("top_compile", "top_cross"):
            for row in stats[group]:
                print(f"  {group} ns={row['compile_ns']} cross_ns={row['cross_compile_ns']} "
                      f"blocks={row['blocks']} pids={row['pids']} fpcr={row['fpcr']}", label(row))
    print()
    for note in report["notes"]:
        print(" ", note)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("log", help="one stderr log, .gz, or - for stdin")
    parser.add_argument("--dsc", type=Path, help="main arm64e DSC file or its directory (modern split layout)")
    parser.add_argument("--pid", type=int, action="append", help="host PID, repeatable")
    parser.add_argument("--name", action="append", help="exact NAME, repeatable")
    parser.add_argument("--thread", type=lambda s: int(s, 0), action="append",
                        help="guest thread/port, repeatable (filters samples only)")
    parser.add_argument("--start-us", type=int, default=0, help="inclusive monotonic window start")
    parser.add_argument("--end-us", type=int, default=LIMIT, help="exclusive monotonic window end")
    parser.add_argument("--top", type=int, default=10, help="rows per ranking (JSON includes all threads)")
    parser.add_argument("--json", action="store_true", help="emit one JSON object")
    query = parser.add_mutually_exclusive_group()
    query.add_argument("--host-pc", type=lambda s: int(s, 16), help="look up host IP in hot code (hex)")
    query.add_argument("--guest-pc", type=lambda s: int(s, 16), help="look up guest block entry (hex)")
    parser.add_argument("--at-us", type=int, help="mapping snapshot time inclusive (default end of log)")
    args = parser.parse_args()
    if args.top < 1 or not 0 <= args.start_us < args.end_us <= LIMIT:
        parser.error("expected --top >= 1 and 0 <= start-us < end-us")
    if args.host_pc is not None or args.guest_pc is not None:
        if args.thread:
            parser.error("block mappings have no guest thread ID")
        if args.start_us or args.end_us != LIMIT:
            parser.error("use --at-us for mapping queries instead of a report window")
        if args.at_us is None:
            args.at_us = LIMIT
        if not 0 <= args.at_us <= LIMIT or not 0 <= (args.host_pc or args.guest_pc or 0) < LIMIT:
            parser.error("invalid timestamp or PC")
    elif args.at_us is not None:
        parser.error("--at-us requires --host-pc or --guest-pc")
    try:
        with ExitStack() as stack:
            cache = None
            if args.dsc:
                path = args.dsc / "dyld_shared_cache_arm64e" if args.dsc.is_dir() else args.dsc
                cache = Cache(path, stack)
            stream = sys.stdin.buffer
            if args.log != "-":
                opener = gzip.open if args.log.endswith(".gz") else open
                stream = stack.enter_context(opener(args.log, "rb"))
            report = analyze(stream, args, cache)
    except (OSError, EOFError, ValueError, struct.error) as exc:
        parser.error(str(exc))
    if args.json:
        print(json.dumps(report))
    else:
        output(report, args.top)


if __name__ == "__main__":
    main()
