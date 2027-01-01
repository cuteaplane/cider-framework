#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Summarize sampled guest motion, using actual input timestamps and logical points."""

import argparse
import bisect
import json
import math
import statistics
from pathlib import Path


def summarize(trace, change_threshold=100):
    """Treat missing samples as unknown. Bounds refer to sample completion times."""
    drag = trace["mode"] == "drag"
    if not drag and trace["mode"] != "scroll":
        raise ValueError("unknown gesture")
    samples = trace["samples"]
    events = trace["events"]
    start, stop = trace["begin"], trace["end"]
    if not samples or len(events) < 2 or not start < stop:
        raise ValueError("empty trace or zero duration")
    for stream in (events, samples):
        if any(not math.isfinite(t) or not math.isfinite(y) for t, y in stream):
            raise ValueError("non-finite trace")
        if any(b[0] <= a[0] for a, b in zip(stream, stream[1:])):
            raise ValueError("unordered trace")
    if (events[0][0] != start or events[-1][0] > stop or samples[-1][0] <= stop
            or not any(start <= t <= stop for t, _ in samples)):
        raise ValueError("incomplete observation")
    input_times = [t for t, _ in events]
    changes = []
    prev = 0
    errors = []
    for t, y in samples:
        if t < start:
            continue
        if (abs(y - prev) >= 0.5 if drag else y > change_threshold):
            changes.append(t)
        prev = y
        if drag and t <= stop:
            errors.append(abs(y - events[bisect.bisect_right(input_times, t) - 1][1]))
    if not changes:
        raise ValueError("no sampled motion")
    active = [start] + [t for t in changes if t < stop] + [stop]
    gaps = [b - a for a, b in zip(active, active[1:])]
    result = dict(mode=trace["mode"], reverse=trace["reverse"], hz=trace["hz"],
                  leg_ms=round(trace["leg"] * 1000), duration_ms=round((stop - start) * 1000, 2),
                  distance_pt=abs(trace["distance"]), changes_during_input=len(active)-2,
                  first_ms=round(1000 * (changes[0] - start), 2),
                  max_stationary_ms=round(1000 * max(gaps), 2),
                  last_change_after_release_ms=round(1000 * max(0, changes[-1] - stop), 2),
                  quiet_tail_ms=round(1000 * (samples[-1][0] - changes[-1]), 2),
                  max_sampling_gap_ms=round(1000 * max(b[0] - a[0] for a, b in zip(samples, samples[1:])), 2))
    if drag:
        turn = max(abs(y) for _, y in events)
        if abs(samples[-1][1] - events[-1][1]) > 3:
            raise ValueError("wrong final window position")
        result.update(max_sampled_error_pt=max(errors), median_sampled_error_pt=statistics.median(errors),
                      sampled_travel_pt=max(abs(y) for _, y in samples),
                      turn_shortfall_pt=turn - max(abs(y) for _, y in samples))
    return result


def swipe_series(traces, threshold=350):
    """Grid captures contain seconds from gesture start and adjacent changed pixels."""
    if threshold < 0:
        raise ValueError("negative pixel threshold")
    rows = []
    for samples in traces:
        if (not samples or samples[-1][0] < .2 or
                any(not math.isfinite(t) or not math.isfinite(v) or v < 0 for t, v in samples) or
                any(a[0] >= b[0] for a, b in zip(samples, samples[1:]))):
            raise ValueError("invalid or incomplete grid samples")
        # The first of twelve deltas is scheduled at 1/60 s. Exclude
        # earlier icon updates but keep the original gesture time origin.
        changes = [t for t, v in samples if t >= 1 / 60 and v > threshold]
        # The panel only reports new pictures. A long gap can be either
        # missing observations or a stationary display. Count all samples,
        # including unchanged grid regions, and clip gaps to the input.
        times = [0.] + [t for t, _ in samples if 0 < t < .2] + [.2]
        rows.append(dict(changes_ms=[round(1000 * t, 5) for t in changes[:4]],
                         max_sample_gap_200ms=round(1000 * max(b - a for a, b in zip(times, times[1:])), 5),
                         first_gap_ms=round(1000 * (changes[1] - changes[0]), 5)
                         if len(changes) >= 2 else None,
                         changes_200ms=sum(t <= .2 for t in changes)))
    if not rows:
        raise ValueError("no gestures")

    def metric(values):
        return dict(observed=len(values), median_ms=round(statistics.median(values), 3) if values else None)

    return dict(gestures=rows, threshold=threshold,
                changes=[metric([r["changes_ms"][i] for r in rows if len(r["changes_ms"]) > i])
                         for i in range(4)],
                first_gap=metric([r["first_gap_ms"] for r in rows if r["first_gap_ms"] is not None]),
                max_sample_gap_200ms=metric([r["max_sample_gap_200ms"] for r in rows]),
                swipes_with_two_changes_200ms=sum(r["changes_200ms"] >= 2 for r in rows),
                changes_200ms=sum(r["changes_200ms"] for r in rows))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", type=Path, nargs="+")
    parser.add_argument("--swipe-tsv", action="store_true",
                        help="one two-column grid TSV per gesture, first delta at 1/60 s")
    parser.add_argument("--change-threshold", type=int,
                        help="minimum changed sample pixels for scroll (exclusive)")
    args = parser.parse_args()
    if args.change_threshold is not None and args.change_threshold < 0:
        parser.error("negative pixel threshold")
    if args.swipe_tsv:
        try:
            traces = [[(float(t), int(v)) for t, v in (line.split() for line in path.read_text().splitlines())]
                      for path in args.trace]
            print(json.dumps(swipe_series(traces, 350 if args.change_threshold is None else args.change_threshold)))
        except ValueError as e:
            parser.error(str(e))
        return
    if args.change_threshold is None:
        args.change_threshold = 100
    for path in args.trace:
        for n, line in enumerate(path.read_text().splitlines(), 1):
            try:
                print(json.dumps(summarize(json.loads(line), args.change_threshold)))
            except (KeyError, ValueError, TypeError) as e:
                raise SystemExit(f"{path}:{n}: {e}") from e


if __name__ == "__main__":
    main()
