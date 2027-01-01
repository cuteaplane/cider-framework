#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Measure GPU Direct completions and optional SUD deltas for an Intel desktop.

Run the desktop with --trace-frames and CIDER_KEEP_SESSION=1. Use
CIDER_TRACE_SUD=1 only for diagnostic runs. Pass the printed session directory
and --seconds 60 while performing one continuous gesture, or replay a saved
monotonic interval with --start-ns and --end-ns. GPU replies can precede scanout.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import time

spec = importlib.util.spec_from_file_location(
    "frame_report", Path(__file__).with_name("unrosetta2-frame-report.py"))
gpu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gpu)

# Keep in sync with ports/upstream/dispatch/sud_profile.h.
BUCKETS = ("mach_msg2", "kevent", "thread_switch", "semaphore_wait", "ulock_wait",
           "ulock_wake", "mach_timebase_info", "mach_wait_until", "other_mach",
           "other_bsd", "other")
PROCESSES = ("WindowServer", "Finder")
COUNTER = struct.Struct("<4Q")


def sud_delta(before, after, seconds):
    size = len(PROCESSES) * len(BUCKETS) * COUNTER.size
    if len(before) != size or len(after) != size:
        raise ValueError("unexpected sud.bin size")
    result = {}
    offset = 0
    for process in PROCESSES:
        calls = {}
        for name in BUCKETS:
            a = COUNTER.unpack_from(before, offset)
            b = COUNTER.unpack_from(after, offset)
            offset += COUNTER.size
            if any(y < x for x, y in zip(a, b)):
                raise ValueError("SUD counters decreased")
            entered, returned, cpu, wall = (y-x for x, y in zip(a, b))
            calls[name] = dict(entered=entered, returned=returned,
                               dispatch_cpu_ms=cpu/1e6, dispatch_wall_ms=wall/1e6)
        total = sum(c["entered"] for c in calls.values())
        result[process] = dict(calls=calls, entries_per_s=total/seconds,
                               dispatch_cpu_ms_per_s=sum(c["dispatch_cpu_ms"] for c in calls.values())/seconds)
    return result


def cadence(stamps, start, end):
    if end <= start:
        raise ValueError("empty time interval")
    times = sorted(t for t in stamps if start <= t < end)
    gaps = [b-a for a, b in zip(times, times[1:])]
    slow = sum(g > 25_000_000 for g in gaps)
    # An unfinished stall at either boundary has no second completion.
    # Treat its visible duration as a lower bound. Keep the original tail
    # sample size so crossing a multiple of 100 cannot improve the score.
    edges = [times[0]-start, end-times[-1]] if times else [end-start]
    window = gaps + edges
    worst = sorted(window, reverse=True)[:len(gaps)]
    return dict(count=len(times), hz=len(times)*1e9/(end-start),
                low_1pct_hz=gpu.low_hz(gaps), interval_ms=gpu.distribution(gaps),
                over_25ms_pct=100*slow/len(gaps) if gaps else None,
                over_50ms=sum(g > 50_000_000 for g in gaps),
                window_max_gap_ms=max(window)/1e6,
                window_over_50ms=sum(g > 50_000_000 for g in window),
                window_low_1pct_hz=gpu.low_hz(worst),
                leading_ms=(times[0]-start)/1e6 if times else None,
                trailing_ms=(end-times[-1])/1e6 if times else None)


def ordered_swaps(prev, cur):
    return (0 < prev["swap_ns"] <= prev["start_ns"] and
            prev["swap_ns"] < cur["swap_ns"] <= cur["start_ns"])


def completion_tail(done):
    # Select the same pairs as low_hz *before* checking swap timestamps.
    # For a matched pair, the completion gap equals the swap gap plus
    # signed changes in queue and service times, including any catch-up.
    n = len(done) - 1
    if n < 100:
        return None
    pairs = sorted(zip(done, done[1:]), reverse=True,
                   key=lambda pair: pair[1]["end_ns"] - pair[0]["end_ns"])[:(n+99)//100]
    totals = dict(completion=0, swap=0, queue_delta=0, service_delta=0)
    valid = 0
    for prev, cur in pairs:
        if not ordered_swaps(prev, cur):
            continue
        valid += 1
        swap = cur["swap_ns"] - prev["swap_ns"]
        start = cur["start_ns"] - prev["start_ns"]
        end = cur["end_ns"] - prev["end_ns"]
        totals["completion"] += end
        totals["swap"] += swap
        totals["queue_delta"] += start - swap
        totals["service_delta"] += end - start
    return dict(pairs=len(pairs), ordered_swap_pairs=valid,
                matched_mean_ms={k: round(v/valid/1e6, 6) for k, v in totals.items()}
                if valid else None)


def completion_gaps(done):
    # Compare consecutive confirmed frames in completion order. A longer
    # swap interval is evidence of uneven delivery to the host, but cannot
    # distinguish guest CPU time, earlier GPU work and backpressure.
    valid = long = slow_swap = 0
    for prev, cur in zip(done, done[1:]):
        if cur["end_ns"] - prev["end_ns"] <= 25_000_000:
            continue
        long += 1
        if not ordered_swaps(prev, cur):
            continue
        valid += 1
        slow_swap += cur["swap_ns"] - prev["swap_ns"] > 25_000_000
    return dict(over_25ms=long, ordered_swap_pairs=valid, swap_also_over_25ms=slow_swap)


def report(session, start, end, *, timeline=False):
    with (session/"logs"/"gpu-host.log").open(errors="replace") as stream:
        frames, records, inputs = gpu.read_log(stream, start, end)
    frames = [f for f in frames if f["op"] == "present"]
    stats = gpu.summarize(frames, records, start, end, inputs)
    done = [f for f in frames if f["surface"] and gpu.confirmed(f)]
    submitted = [f["swap_ns"] for f in frames if f["surface"]
                 and 0 < f["swap_ns"] <= f["start_ns"]]
    # Select both stages by the same request end. Keep in-flight jobs at
    # the bounds out of the interval distribution, including unmatched swaps.
    submitted.sort()
    data = dict(start_ns=start, end_ns=end, seconds=(end-start)/1e9,
                submit_interval_ms=gpu.distribution(b-a for a, b in zip(submitted, submitted[1:])),
                host_completion=cadence((f["end_ns"] for f in done), start, end),
                long_gaps=completion_gaps(done), completion_tail=completion_tail(done),
                outcomes=stats["outcomes"], log=records,
                stage_ms={k: v for k, v in stats["confirmed_ms"].items() if v["n"]},
                note="GPU host confirmations only. No inference of distinct pixels or scanout.")
    if timeline:
        fields = ("seq", "swap_id", "surface", "state", "result", "swap_ns", *gpu.STAMPS)
        data["timeline"] = [
            dict({key: frame[key] for key in fields},
                 counted=bool(frame["surface"] and gpu.confirmed(frame)))
            for frame in frames
        ]
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("session", type=Path)
    parser.add_argument("--seconds", type=int)
    parser.add_argument("--start-ns", type=int)
    parser.add_argument("--end-ns", type=int)
    parser.add_argument("--timeline", action="store_true",
                        help="include every present request and its monotonic stage timestamps")
    args = parser.parse_args()
    start, end = args.start_ns, args.end_ns
    before = None
    if args.seconds is not None:
        if start is not None or end is not None or args.seconds <= 0:
            parser.error("use a positive --seconds alone")
        sud = args.session/"sud.bin"
        before = sud.read_bytes() if sud.exists() else None
        start = time.monotonic_ns()
        time.sleep(args.seconds)
        end = time.monotonic_ns()
        if before is not None:
            after = sud.read_bytes()
    elif start is None or end is None or start < 0 or start >= end:
        parser.error("provide --seconds or an ordered pair of monotonic bounds")
    data = report(args.session, start, end, timeline=args.timeline)
    if before is not None:
        data["sud"] = sud_delta(before, after, data["seconds"])
    print(json.dumps(data, indent=2))


if __name__ == "__main__":
    main()
