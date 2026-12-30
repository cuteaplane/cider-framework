#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Report one gpu-host --trace-frames session on CLOCK_MONOTONIC.

    python3 scripts/unrosetta2-frame-report.py logs/gpu-host.log --drag boost-00-0-20.txt
    python3 scripts/unrosetta2-frame-report.py logs/gpu-host.log --boot-log logs/boot.log --timeline
    python3 scripts/unrosetta2-frame-report.py logs/gpu-host.log --boot-log logs/boot.log --adjacent
    python3 scripts/unrosetta2-frame-report.py logs/gpu-host.log --start 75900.16780436 --end 75904.16787478
    python3 scripts/unrosetta2-frame-report.py - --start-ns 75900167804360 --end-ns 75904167874780 --timeline

Pass --trace-frames to gpu-host and retain both frame: and frame-reply: lines.
Set UNROSETTA2_TRACE_TIMELINE=1 on the launcher for Linux direct pointer
and translated HID/SwapEnd diagnostics. Use both logs from the same session.
Use time.monotonic_ns() on the same host to delimit an interaction.
Select requests by End in [start, end). Keep all stages of each selected
request, including late replies. Repeat --drag for separate gestures from
the same run. Rates exclude gaps and intervals never cross gesture boundaries.
Only the reply matching the state observed by the waiter contributes
to the wait breakdown. Zero stamps mean
absent. One file must cover a single host run since seq numbers can restart.
"""

import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
from contextlib import ExitStack
from itertools import islice
import json
from pathlib import Path
import re
from statistics import median
import sys

STAMPS = ("start_ns", "ready_ns", "locked_ns", "posted_ns", "observed_ns", "returned_ns", "end_ns")
REPLY_KIND = {"drawn": "idcp", "shown": "complete", "refused": "refused"}
STATES = (*REPLY_KIND, "pending", "none")
ADJACENT_GROUPS = ("all", "same_surface", "changed_surface")
ENGINE_COUNTERS = ("engine_ns", "engine_cpu_ns", "compile_ns", "runs")
READY_COUNTERS = ("known_run_ns", "with_peer_ns", "peer_sum_ns")
LANE_FIELDS = ("lane_pid", "lane_tid", "entry_cpu_ns", "return_cpu_ns", *ENGINE_COUNTERS)
MARKER = re.compile(r"(?:^|\s)(frame(?:-reply|-pointer|-pointer-loss)?):\s*")
BOOT_MARKER = re.compile(r"(?:^|\s)(frame-(?:swap|hid)):\s*")
NOTES = [
    "Host completions count non-clear drawn (IDCP) or shown (COMPLETE) requests only.",
    "Host completion timing alone does not measure pixel changes, scanout or input-to-motion latency.",
    "Swap intervals use wire swap_ns only. Adapter entry is after mobile connection lookup.",
    "Ready can be immediate. Post to observed includes scheduling and mutex reacquisition.",
    "IDCP permits source reuse. Its service timestamp measures neither GPU time nor scanout.",
    "Reply times are sampled under the present lock, then immediately before notify_all.",
    "Notify to observed is an interval. A concurrent wake can satisfy the predicate too.",
    "Wait splits use the observed state. Async intervals include subsequent COMPLETE or IDCP replies.",
    "Durations in ms use the median and nearest-rank upper percentiles. Missing stages have n=0.",
]


def uint(value, bits=64):
    if not re.fullmatch(r"[0-9]{1,20}", value) or int(value) >= 1 << bits:
        raise ValueError("invalid unsigned integer")
    return int(value)


def seconds(value):
    whole, _, fraction = value.partition(".")
    if not whole or not re.fullmatch(r"[0-9]{0,9}", fraction):
        raise ValueError("expected monotonic seconds with at most nine decimal places")
    return uint(whole + fraction.ljust(9, "0"))


def drag_bounds(path):
    marks = defaultdict(list)
    with path.open() as stream:
        for line in stream:
            words = line.split()
            if words and words[0] in ("down", "up"):
                if len(words) < 2:
                    raise ValueError("missing drag timestamp")
                marks[words[0]].append(seconds(words[1]))
    if len(marks["down"]) != 1 or len(marks["up"]) != 1:
        raise ValueError("expected exactly one down and one up in drag file")
    return marks["down"][0], marks["up"][0]


def low_hz(intervals):
    # Average the slowest whole 1% of observed intervals, including
    # stalls above p99. A shorter trace cannot resolve a 1% tail.
    if len(intervals) < 100:
        return None
    slow = sorted(intervals, reverse=True)[:(len(intervals) + 99) // 100]
    duration = sum(slow)
    return round(len(slow) * 1e9 / duration, 6) if duration else None


def edge_motion(path, bounds, travel, intervals=None, hid=(), after_empty=None):
    """Sampled window position during a constant-speed, one-way drag."""
    down, up = bounds
    stamps, positions = [], []
    height = None
    with path.open() as stream:
        for line in stream:
            fields = line.split()
            if fields[:1] != ["edge"]:
                continue
            if len(fields) != 4:
                raise ValueError("expected edge <seconds> <y> <height>")
            t, y, h = seconds(fields[1]), uint(fields[2]), uint(fields[3])
            if y >= h or (stamps and (t <= stamps[-1] or height != h)):
                raise ValueError("invalid edge order, position or height")
            height = h
            stamps.append(t)
            positions.append(y)
    if not stamps or stamps[0] > down or stamps[-1] <= up:
        raise ValueError("edge samples must bracket the entire drag")
    distance = positions[-1] - positions[0]
    if not distance or abs(abs(distance) - travel) > max(2, travel // 100):
        raise ValueError("edge did not reach the requested travel")
    changes = [i for i in range(1, len(stamps)) if positions[i] != positions[i-1]]
    if stamps[changes[0]] <= down or any((positions[i] - positions[i-1]) * distance < 0 for i in changes):
        raise ValueError("edge moved before the drag or reversed")
    if changes[-1] == len(stamps) - 1:
        raise ValueError("need a steady final edge sample")

    # Sample and hold at equal times over the final three quarters.
    # Comparing against the commanded trajectory keeps stalls in the result.
    span = up - down
    lag = []
    for step in range(100, 400):
        elapsed = span * step // 400
        index = bisect_right(stamps, down + elapsed) - 1
        lag.append(elapsed - span * abs(positions[index] - positions[0]) / travel)

    # Compare the path at one enqueue with the first edge sample *after*
    # the next enqueue observed an empty queue. Never use the earlier
    # sample-and-hold position here: it may predate the empty observation.
    if after_empty is not None:
        for prev, curr in zip(hid, hid[1:]):
            if (not prev["queued"] or prev["nonempty"] < 0 or curr["nonempty"] != 0
                    or prev["done_ns"] > curr["locked_ns"]):
                continue
            elapsed = prev["locked_ns"] - down
            index = bisect_right(stamps, curr["done_ns"])
            if elapsed >= span // 4 and index < len(stamps) and stamps[index] <= up:
                after_empty.append(elapsed - span * abs(positions[index] - positions[0]) / travel)

    def bracket(i, origin):
        return [(stamps[j] - origin) / 1e6 for j in (i-1, i)]

    # Use the first sample that shows each new position. Repeated samples
    # extend the preceding gap. Never bridge separate drag gestures.
    gaps = [stamps[b] - stamps[a] for a, b in zip(changes, changes[1:])]
    if intervals is not None:
        intervals.extend(gaps)
    return dict(changes=len(changes), changes_per_drag_s=len(changes) * 1e9 / span,
                change_interval_ms=distribution(gaps),
                first_from_down_ms=bracket(changes[0], down), last_from_up_ms=bracket(changes[-1], up),
                sample_interval_ms=distribution(b-a for a, b in zip(stamps, stamps[1:])),
                tracking_lag_ms=distribution(lag, include_min=True))


def select_drags(rows, key, windows):
    # Match replies and check uniqueness against the entire session first.
    starts = [a for a, _ in windows]
    result = []
    for row in rows:
        index = bisect_right(starts, row[key]) - 1
        if index >= 0 and row[key] < windows[index][1]:
            row["drag_index"] = index
            result.append(row)
    return result


def parse_frame(fields):
    stamps = [uint(x) for x in fields["ns"].split(",")]
    visited = [t for t in stamps if t]
    if (len(stamps) != len(STAMPS) or not stamps[0] or not stamps[-1]
            or visited != sorted(visited)):
        raise ValueError("invalid stage timestamps")
    op, state = fields["op"], fields["state"]
    if op not in ("present", "swap") or state not in STATES:
        raise ValueError("unknown request or state")
    result = fields["result"]
    if not re.fullmatch(r"0x[0-9a-fA-F]{1,16}|[0-9]{1,20}", result):
        raise ValueError("invalid result")
    frame = dict(zip(STAMPS, stamps))
    frame.update(op=op, state=state, result=int(result, 16) if result.startswith("0x") else uint(result),
                 seq=uint(fields["seq"]), surface=uint(fields["surface"], 32),
                 swap_ns=uint(fields["swap_ns"]), swap_id=uint(fields.get("swap_id", "0"), 32))
    for event in ("wait", "release"):
        name, value = fields[event].split(":")
        frame[event] = [uint(name), uint(value)]
    return frame


def fields_of(line, marker, *, is_swap=False):
    fields, lane, ready = {}, {}, {}
    for item in line[marker.end():].split():
        key, sep, value = item.partition("=")
        # A truncated or duplicate optional suffix must not invalidate the RPC.
        if is_swap and key in LANE_FIELDS:
            lane[key] = value if key not in lane else ""
        elif is_swap and key in READY_COUNTERS:
            ready[key] = value if key not in ready else ""
        elif is_swap and not sep and any(name.startswith(key) for name in READY_COUNTERS):
            break
        elif not sep and (lane or (is_swap and "lane_pid".startswith(key))):
            return fields
        elif not sep or key in fields:
            raise ValueError("invalid or duplicate key")
        else:
            fields[key] = value
    if len(lane) == len(LANE_FIELDS):
        fields.update(lane)
        if len(ready) == len(READY_COUNTERS):
            fields.update(ready)
    return fields


def parse_event(kind, fields):
    stages = {
        "frame-swap": ("entry_ns", "call_ns", "return_ns"),
        "frame-pointer": ("enter_ns", "queued_ns", "taken_ns", "done_ns"),
        "frame-hid": ("enter_ns", "locked_ns", "done_ns"),
    }[kind]
    stamps = [uint(fields[name]) for name in stages]
    if not stamps[0] or stamps != sorted(stamps):
        raise ValueError("invalid event times")
    row = dict(zip(stages, stamps), kind=kind)
    if kind == "frame-swap":
        row.update(surface=uint(fields["surface"], 32), swap_id=uint(fields["swap_id"], 32),
                   host=uint(fields["host"], 1), waits=uint(fields["waits"], 32), wait_ns=uint(fields["wait_ns"]))
        if row["wait_ns"] > row["call_ns"] - row["entry_ns"] or (not row["waits"] and row["wait_ns"]):
            raise ValueError("invalid producer waits")
        if "peers" in fields:
            for name in ("peers", "rpc_cpu_ns"):
                row[name] = -1 if fields[name] == "-1" else uint(fields[name])
            row.update(raw_waits=uint(fields["raw_waits"]), raw_signals=uint(fields["raw_signals"]),
                       copied=uint(fields["copied"], 1))
            if row["peers"] > 63 or not row["waits"] <= row["raw_waits"] <= 5 or row["raw_signals"] > 5:
                raise ValueError("invalid SwapEnd snapshot")
        if "lane_pid" in fields:
            try:
                lane = {k: -1 if k in ENGINE_COUNTERS and fields[k] == "-1" else uint(fields[k])
                        for k in LANE_FIELDS}
            except (KeyError, ValueError):
                pass
            else:
                if all(0 < lane[k] < 1 << 31 for k in ("lane_pid", "lane_tid")):
                    row.update(lane)
                    if "known_run_ns" in fields:
                        try:
                            known, shared, weighted = (uint(fields[k], 63) for k in READY_COUNTERS)
                        except (KeyError, ValueError):
                            pass
                        else:
                            if shared <= known <= lane["engine_ns"] and shared <= weighted <= 63 * shared:
                                row.update(known_run_ns=known, with_peer_ns=shared, peer_sum_ns=weighted)
    elif kind == "frame-pointer":
        row.update(merged=uint(fields["merged"], 1), depth=uint(fields["depth"], 32))
    else:
        nonempty = -1 if fields["nonempty"] == "-1" else uint(fields["nonempty"], 1)
        row.update(sample_ns=uint(fields["sample_ns"]), queued=uint(fields["queued"], 1), nonempty=nonempty)
    return row


def read_log(lines, start, end, boot=(), *, adjacent=False):
    frames, replies = [], defaultdict(dict)
    inputs, calls = [], defaultdict(list)
    swaps = []
    sequences = Counter()
    records = dict(requests=0, replies=0, malformed=0, first_malformed_lines=[], pointer_overflow=0,
                   adapter_calls=0, malformed_boot=0, ambiguous_links=0)

    def selected(stamp):
        return (start is None or stamp >= start) and (end is None or stamp < end)

    for number, line in enumerate(boot, 1):
        if "frame-" not in line:
            continue
        marker = BOOT_MARKER.search(line)
        if not marker:
            continue
        try:
            event = parse_event(marker[1], fields_of(line, marker, is_swap=marker[1] == "frame-swap"))
        except (ValueError, KeyError):
            records["malformed_boot"] += 1
            continue
        if marker[1] == "frame-swap":
            records["adapter_calls"] += 1
            event["boot_line"] = number
            if adjacent:
                swaps.append(event)
            if event["swap_id"] and event["surface"]:
                calls[event["swap_id"], event["surface"]].append(event)
        elif selected(event["enter_ns"]):
            inputs.append(event)

    # Even an unlinked SwapEnd can interrupt a lane. Unknown lanes are
    # barriers. Use entry order because the trace is written after return.
    if any("lane_pid" in s for s in swaps):
        previous = {}
        for swap in sorted(swaps, key=lambda s: s["entry_ns"]):
            if "lane_pid" not in swap:
                previous.clear()
                continue
            lane = swap["lane_pid"], swap["lane_tid"]
            swap["previous_lane_line"] = previous.get(lane)
            previous[lane] = swap["boot_line"]

    # Check uniqueness against the full session, even across a window edge.
    matches = Counter()
    for line_no, line in enumerate(lines, 1):
        marker = MARKER.search(line)
        if not marker:
            continue
        try:
            fields = fields_of(line, marker)
            if marker[1] == "frame-pointer":
                event = parse_event(marker[1], fields)
                if selected(event["enter_ns"]):
                    inputs.append(event)
            elif marker[1] == "frame-pointer-loss":
                records["pointer_overflow"] += uint(fields["count"])
            elif marker[1] == "frame":
                frame = parse_frame(fields)
                finish = frame["end_ns"]
                records["first_end_ns"] = min(records.get("first_end_ns", finish), finish)
                records["last_end_ns"] = max(records.get("last_end_ns", finish), finish)
                records["requests"] += 1
                if frame["seq"]:
                    sequences[frame["seq"]] += 1
                if frame["op"] == "present" and frame["swap_id"]:
                    candidates = [c for c in calls.get((frame["swap_id"], frame["surface"]), ())
                                  if c["call_ns"] <= frame["start_ns"] and finish <= c["return_ns"]]
                    for call in candidates:
                        matches[call["boot_line"]] += 1
                    if len(candidates) == 1:
                        frame["adapter"] = candidates[0]
                    elif candidates:
                        records["ambiguous_links"] += 1
                if selected(finish):
                    frames.append(frame)
            else:
                seq, kind = uint(fields["seq"]), fields["kind"]
                seen, notify = uint(fields["seen_ns"]), uint(fields["notify_ns"])
                if not seq or kind not in REPLY_KIND.values() or not seen or (notify and notify < seen):
                    raise ValueError("invalid reply")
                # A duplicate reply makes this pair ambiguous even when identical.
                replies[seq][kind] = None if kind in replies[seq] else dict(seen_ns=seen, notify_ns=notify)
                records["replies"] += 1
        except (ValueError, KeyError):
            records["malformed"] += 1
            if records["malformed"] <= 5:
                records["first_malformed_lines"].append(line_no)
    records["reused_sequences"] = sum(n > 1 for n in sequences.values())
    records["unmatched_reply_sequences"] = len(replies.keys() - sequences.keys())
    records["duplicate_reply_kinds"] = sum(r is None for kinds in replies.values() for r in kinds.values())
    for frame in frames:
        seq = frame["seq"]
        frame["replies"] = replies.get(seq, {}) if sequences[seq] == 1 else {}
        if "adapter" in frame and matches[frame["adapter"]["boot_line"]] != 1:
            del frame["adapter"]
            records["ambiguous_links"] += 1
    inputs.sort(key=lambda event: event["enter_ns"])
    return sorted(frames, key=lambda f: f["end_ns"]), records, inputs


def distribution(samples, *, include_min=False, divisor=1_000_000):
    values = sorted(samples)
    n = len(values)
    if not n:
        return {"n": 0}

    def scaled(t):
        return round(t / divisor, 6)

    result = dict(n=n, mean=scaled(sum(values) / n), p50=scaled(median(values)),
                  p90=scaled(values[(90 * n - 1) // 100]), p95=scaled(values[(95 * n - 1) // 100]),
                  p99=scaled(values[(99 * n - 1) // 100]),
                  max=scaled(values[-1]))
    if include_min:
        result["min"] = scaled(values[0])
    return result


def confirmed(frame):
    if frame["state"] not in ("drawn", "shown"):
        return False
    if frame["op"] == "present":
        return frame["result"] == 0
    # gpulink::SwapResult. Held can mean COMPLETE without IDCP or a timeout.
    if frame["state"] == "drawn":
        return frame["result"] in (4, 5)
    return frame["result"] == 3


def in_wait(frame, reply):
    return 0 < frame["posted_ns"] <= reply["seen_ns"] <= frame["observed_ns"]


def previous_phase(frame, name, next_entry):
    reply = frame["replies"].get(name)
    if not reply or reply["seen_ns"] < frame["posted_ns"]:
        return "unknown"
    if reply["seen_ns"] <= frame["adapter"]["return_ns"]:
        return "by_return"
    return "in_gap" if reply["seen_ns"] <= next_entry else "after_entry"


def lane_gap(a, b):
    """Measure only adjacent swaps on the same Linux process and thread."""
    if b.get("previous_lane_line") != a["boot_line"]:
        return None
    wall = b["entry_ns"] - a["return_ns"]
    gap = {}
    start, end = a["return_cpu_ns"], b["entry_cpu_ns"]
    if (0 < start <= end and a["entry_cpu_ns"] <= start
            and (not b["return_cpu_ns"] or end <= b["return_cpu_ns"])):
        gap["cpu"] = dict(return_to_entry=wall, thread_cpu=end - start)

    # Entry snapshots span whole Engine::run calls. CPU and wall clocks
    # have different sampling boundaries, so never clamp one to the other.
    if a["compile_ns"] <= a["engine_ns"] and all(0 <= a[k] <= b[k] for k in ENGINE_COUNTERS):
        engine, cpu, compile_ns, runs = (b[k] - a[k] for k in ENGINE_COUNTERS)
        if compile_ns <= engine <= wall and (runs or not (engine or cpu)):
            gap["engine"] = dict(return_to_entry=wall, engine=engine, engine_cpu=cpu,
                                 compile=compile_ns, outside_engine=wall - engine,
                                 engine_no_compile=engine - compile_ns, runs=runs)
            # Unknown readiness is not evidence of a solo run. Use only
            # intervals for which both snapshots have valid counters.
            if all(0 <= a.get(k, -1) <= b.get(k, -1) for k in READY_COUNTERS):
                known, shared, weighted = (b[k] - a[k] for k in READY_COUNTERS)
                if (0 < known <= engine and 0 <= shared <= known
                        and shared <= weighted <= 63 * shared):
                    gap["readiness"] = dict(return_to_entry=wall, known_run=known,
                                            with_peer=shared, peer_sum=weighted)
    return gap


def lane_stats(gaps):
    # Each table carries the wall denominator for exactly its own samples.
    result = dict(pairs=len(gaps))
    for kind in ("cpu", "engine", "readiness"):
        times = defaultdict(list)
        for gap in gaps:
            for key, value in gap.get(kind, {}).items():
                times[key].append(value)
        runs = times.pop("runs", [])
        table = dict(pairs=len(times.get("return_to_entry", ())),
                     total_ns={k: sum(v) for k, v in times.items()},
                     ms={k: distribution(v, include_min=True) for k, v in times.items()})
        if runs:
            table.update(total_runs=sum(runs), runs=distribution(runs, include_min=True, divisor=1))
        if kind == "readiness":
            if not table["pairs"]:
                continue
            ns = table["total_ns"]
            table.update(with_peer_pct=round(100 * ns["with_peer"] / ns["known_run"], 3),
                         mean_ready=round(1 + ns["peer_sum"] / ns["known_run"], 3))
        result[kind] = table
    return result


def adjacent_stats(frames, timeline=False):
    """Compare consecutive recorded Ends A, B. Never join across an excluded row."""
    counts = Counter(candidates=0, unmatched_or_unconfirmed=0, invalid_reply=0,
                     unordered_or_overlapping=0, pairs=0)
    metrics = ("prev_post_to_seen", "return_to_entry", "entry_to_post", "post_to_seen",
               "post_to_idcp", "post_to_complete", "seen_to_rpc_return", "entry_to_rpc_return")
    samples = {g: {k: [] for k in metrics} for g in ADJACENT_GROUPS}
    lanes = {g: [] for g in ADJACENT_GROUPS}
    consecutive = Counter()
    previous = {g: {k: Counter(by_return=0, in_gap=0, after_entry=0, unknown=0)
                    for k in ("idcp", "complete")} for g in ADJACENT_GROUPS}
    for a, b in zip(frames, islice(frames, 1, None)):
        if a.get("drag_index") != b.get("drag_index"):
            continue
        counts["candidates"] += 1
        if not all(f.get("adapter", {}).get("host") and confirmed(f) for f in (a, b)):
            counts["unmatched_or_unconfirmed"] += 1
            continue
        old = a["replies"].get(REPLY_KIND[a["state"]])
        kind = REPLY_KIND[b["state"]]
        new = b["replies"].get(kind)
        if not old or not new or not in_wait(a, old) or not in_wait(b, new):
            counts["invalid_reply"] += 1
            continue
        returned = a["adapter"]["return_ns"]
        entry, end = b["adapter"]["entry_ns"], b["adapter"]["return_ns"]
        if a["seq"] >= b["seq"] or returned > entry:
            counts["unordered_or_overlapping"] += 1
            continue
        counts["pairs"] += 1
        gap = lane_gap(a["adapter"], b["adapter"])
        if timeline:
            b["previous_seq"] = a["seq"]
        # Both replies can arrive, in either order. Only the state observed
        # by B's waiter defines B's synchronous wait. Track A's tail separately.
        phases = {name: previous_phase(a, name, entry) for name in ("idcp", "complete")}
        wait = new["seen_ns"] - b["posted_ns"]
        for group in ("all", "same_surface" if a["surface"] == b["surface"] else "changed_surface"):
            if gap is not None:
                lanes[group].append(gap)
            consecutive[group] += b["seq"] == a["seq"] + 1
            for name, phase in phases.items():
                previous[group][name][phase] += 1
            times = samples[group]
            times["prev_post_to_seen"].append(old["seen_ns"] - a["posted_ns"])
            times["return_to_entry"].append(entry - returned)
            times["entry_to_post"].append(b["posted_ns"] - entry)
            times["post_to_seen"].append(wait)
            times["post_to_" + kind].append(wait)
            times["seen_to_rpc_return"].append(end - new["seen_ns"])
            times["entry_to_rpc_return"].append(end - entry)

    result = dict(counts=dict(counts))
    total = sum(samples["all"]["post_to_seen"])
    has_lane = any("lane_pid" in f.get("adapter", {}) for f in frames)
    for group, times in samples.items():
        sums = {key: sum(values) for key, values in times.items()}
        result[group] = dict(
            pairs=len(times["post_to_seen"]), consecutive_seq=consecutive[group],
            previous=previous[group], total_ns=sums,
            wait_share_pct=round(100 * sums["post_to_seen"] / total, 3) if total else None,
            ms={key: distribution(values, include_min=True) for key, values in times.items()})
        if has_lane:
            result[group]["lane"] = lane_stats(lanes[group])
    return result


def input_stats(inputs):
    counts = Counter(pointer=0, merged=0, ready_for_socket=0, hid=0, queued=0, nonempty=0)
    times = defaultdict(list)
    previous = {}
    hid = []
    for event in inputs:
        enter, done = event["enter_ns"], event["done_ns"]
        is_pointer = event["kind"] == "frame-pointer"
        kind = "pointer" if is_pointer else "hid"
        counts[kind] += 1
        stream = kind, event.get("drag_index", 0)
        if stream in previous:
            times[kind + "_interval"].append(enter - previous[stream])
        previous[stream] = enter
        if is_pointer:
            counts["max_ring_depth"] = max(counts["max_ring_depth"], event["depth"])
            times["callback_to_queue"].append(event["queued_ns"] - enter)
            times["ring_wait"].append(event["taken_ns"] - event["queued_ns"])
            if event["merged"]:
                counts["merged"] += 1
            else:
                counts["ready_for_socket"] += 1
                times["drain_to_output"].append(done - event["taken_ns"])
                times["callback_to_output"].append(done - enter)
        else:
            hid.append(event)
            counts["queued"] += event["queued"]
            counts["nonempty"] += event["nonempty"] == 1
            counts["unknown_queue"] += event["nonempty"] == -1
            times["hid_lock"].append(event["locked_ns"] - enter)
            if event["queued"]:
                times["hid_enqueue"].append(done - event["locked_ns"])
            if 0 < event["sample_ns"] <= enter:
                times["sample_to_hid"].append(enter - event["sample_ns"])
    # The queue is sampled between lock acquisition and done, before enqueue.
    # Work backwards in lock order. Entry and log order can differ from it.
    # A trace has no queue identity, so interpret this only for a single
    # uninterrupted pointer service. An unknown snapshot breaks continuity.
    next_empty = {}
    for event in sorted(hid, key=lambda e: e["locked_ns"], reverse=True):
        drag = event.get("drag_index", 0)
        if event["nonempty"] == -1:
            next_empty.pop(drag, None)
        elif event["queued"] and drag in next_empty:
            locked, done = next_empty[drag]
            if event["done_ns"] <= locked:
                times["hid_to_next_empty"].append(done - event["locked_ns"])
        if event["nonempty"] == 0:
            next_empty[drag] = event["locked_ns"], event["done_ns"]
    return dict(counts), {key: distribution(values) for key, values in sorted(times.items())}


def summarize(frames, records, start, end, inputs=(), windows=()):
    counts = Counter(requests=len(frames), confirmed=0, unconfirmed=0, clear=0, timeout=0)
    outcomes = Counter()
    waits = defaultdict(list)
    times = {key: [] for key in (
        "swap_to_start", "start_to_ready", "ready_to_lock", "lock_to_post", "post_to_observed",
        "post_to_idcp", "idcp_to_notify", "post_to_complete", "complete_to_notify",
        "notify_to_observed", "observed_to_return", "notify_to_return", "return_to_end",
        "host_request", "swap_to_idcp", "swap_to_end", "start_interval", "completion_interval",
    )}
    asynchronous = {key: [] for key in ("all_post_to_complete", "idcp_to_complete", "complete_to_idcp",
                                        "idcp_notify_to_complete")}
    adapter = defaultdict(list)

    def interval(key, a, b):
        if a and b and a <= b:
            times[key].append(b - a)

    stamps = defaultdict(lambda: defaultdict(list))
    for frame in frames:
        op, state = frame["op"], frame["state"]
        outcomes[f"{op}/{state}/{frame['result']:#x}"] += 1
        begin, ready, locked, post, observed, returned, finish = (frame[key] for key in STAMPS)
        if not frame["surface"]:
            counts["clear"] += 1
            continue
        if post and observed:
            waits[state].append(observed - post)
        if state == "pending":
            counts["timeout"] += 1
        if not confirmed(frame):
            counts["unconfirmed"] += 1
            continue
        # Attribute every stage to the gesture selected by request End,
        # even if the adapter entered before the button went down.
        group = stamps[frame.get("drag_index", 0)]
        group["start"].append(begin)
        group["completion"].append(finish)
        counts["confirmed"] += 1
        swap = frame["swap_ns"]
        if not swap or swap > begin:
            counts["missing_swap_ns" if not swap else "swap_after_start"] += 1
            swap = 0
        interval("swap_to_start", swap, begin)
        interval("start_to_ready", begin, ready)
        interval("ready_to_lock", ready, locked)
        interval("lock_to_post", locked, post)
        interval("post_to_observed", post, observed)
        interval("observed_to_return", observed, returned)
        interval("return_to_end", returned, finish)
        interval("host_request", begin, finish)
        interval("swap_to_end", swap, finish)

        call = frame.get("adapter")
        if call and call["host"]:
            counts["adapter_confirmed"] += 1
            entry = call["entry_ns"]
            group["entry"].append(entry)
            adapter["entry_to_call"].append(call["call_ns"] - entry)
            if "peers" in call:
                counts["swap_snapshots"] += 1
                counts["rpc_copied"] += call["copied"]
                if call["rpc_cpu_ns"] >= 0:
                    adapter["rpc_thread_cpu"].append(call["rpc_cpu_ns"])
                if call["peers"] >= 0:
                    rpc = call["return_ns"] - call["call_ns"]
                    adapter["rpc_with_peer" if call["peers"] else "rpc_without_peer"].append(rpc)
                    if call["peers"] and not (call["raw_waits"] or call["raw_signals"]):
                        adapter["rpc_peer_no_events"].append(rpc)
            if call["waits"]:
                adapter["event_wait_sum"].append(call["wait_ns"])
            adapter["call_to_start"].append(begin - call["call_ns"])
            adapter["end_to_rpc_return"].append(call["return_ns"] - finish)
            adapter["entry_to_end"].append(finish - entry)
            adapter["entry_to_rpc_return"].append(call["return_ns"] - entry)
            if observed:
                adapter["entry_to_observed"].append(observed - entry)

        # A Linux direct plane can deliver COMPLETE first and return its
        # source much later. These additional replies are outside the wait.
        complete = frame["replies"].get("complete")
        idcp = frame["replies"].get("idcp")
        if complete and post and complete["seen_ns"] >= post:
            done = complete["seen_ns"]
            asynchronous["all_post_to_complete"].append(done - post)
            if idcp and idcp["seen_ns"] >= post:
                delta = done - idcp["seen_ns"]
                key = "idcp_to_complete" if delta >= 0 else "complete_to_idcp"
                asynchronous[key].append(abs(delta))
                if 0 < idcp["notify_ns"] <= done:
                    asynchronous["idcp_notify_to_complete"].append(done - idcp["notify_ns"])

        kind = REPLY_KIND[state]
        reply = frame["replies"].get(kind)
        if not reply:
            counts["missing_" + kind + "_stamp"] += 1
            continue
        seen, notify = reply["seen_ns"], reply["notify_ns"]
        if not in_wait(frame, reply):
            counts["reply_outside_wait"] += 1
            continue
        interval("post_to_" + kind, post, seen)
        if call and call["host"]:
            adapter["entry_to_" + kind].append(seen - call["entry_ns"])
        if kind == "idcp":
            interval("swap_to_idcp", swap, seen)
        if not notify:
            counts["missing_notify"] += 1
        elif notify > observed:
            # The predicate can be observed before notify_all (e.g. a timeout
            # or another seq's wake). Do not attribute this return to that wake.
            counts["notify_after_observed"] += 1
        else:
            interval(kind + "_to_notify", seen, notify)
            interval("notify_to_observed", notify, observed)
            interval("notify_to_return", notify, returned)
            if call and call["host"]:
                adapter["entry_to_notify"].append(notify - call["entry_ns"])

    for group in stamps.values():
        for key, series in group.items():
            series.sort()
            table = adapter if key == "entry" else times
            table[key + "_interval"].extend(b - a for a, b in zip(series, series[1:]))
    bounded = start is not None and end is not None
    if windows:
        span = sum(b - a for a, b in windows)
    elif bounded:
        span = end - start
    else:
        ends = stamps[0]["completion"]
        span = ends[-1] - ends[0] if ends else 0
    hz = (counts["confirmed"] if bounded else counts["confirmed"] - 1) * 1e9 / span if span else None
    notes = NOTES.copy()
    if counts["adapter_confirmed"]:
        notes.append("Adapter intervals use confirmed submissions only. Event waits are summed per waiting call.")
    elif records["adapter_calls"]:
        notes.append("No confirmed adapter match. Need swap_id, surface and a unique enclosing present RPC.")
    if counts["swap_snapshots"]:
        notes.extend([
            "Peers are other runnable guest threads immediately before present. No new work is polled.",
            "RPC thread CPU brackets the call, including clock costs. Wall time can include descheduling.",
            "No-events excludes all decoded wait and signal ports. Neither peers nor waits establish safe overlap.",
        ])
    if inputs:
        notes.extend([
            "Pointer and HID records are selected by entry time and have no common ID with each other or frames.",
            "Pointer output precedes socket send. Unflushed samples at disconnect or shutdown can be absent.",
            "Ring depth includes all input types. Pointer overflow covers the whole log.",
            "Sample time may come from panel or hostlink pacing. HID enqueue includes any wake.",
            "Nonempty is a snapshot before enqueue. Guest consumption time is unknown.",
            "hid_to_next_empty spans the enqueue lock to the end of the next empty observation "
            "in one drag. Use one continuous pointer service. Missing tails are excluded. "
            "Its sample count can be smaller than queued.",
        ])
    else:
        notes.append("No input records in the selection. Enable UNROSETTA2_TRACE_TIMELINE=1 and pass --boot-log.")
    if not frames:
        hz = None
        notes.insert(0, "No request End in this window. Check the time bounds and clock origin.")
    elif bounded and (start < records["first_end_ns"] or end > records["last_end_ns"]):
        notes.insert(0, "Window extends beyond the recorded Ends. Rate uses the entire requested window.")
    input_counts, input_ms = input_stats(inputs)
    report = dict(
        clock="CLOCK_MONOTONIC", start_ns=start, end_ns=end, selection="start <= End < end",
        log=records, counts=dict(counts), outcomes=dict(sorted(outcomes.items())),
        host_completion_hz=round(hz, 6) if hz is not None else None,
        host_completion_1pct_low_hz=low_hz(times["completion_interval"]),
        rate_basis="count / window" if bounded else "intervals / first-to-last completion span",
        confirmed_ms={key: distribution(values) for key, values in times.items()},
        wait_by_state_ms={key: distribution(values) for key, values in sorted(waits.items())},
        async_ms={key: distribution(values) for key, values in asynchronous.items()},
        adapter_ms={key: distribution(values) for key, values in adapter.items()},
        input_counts=input_counts, input_ms=input_ms, notes=notes)
    if windows:
        report.update(drag_windows_ns=windows, active_ns=span, rate_basis="count / summed drag duration",
                      selection="down <= End < up in any selected drag")
    return report


def print_adjacent_times(group):
    print(f"{'ms':<23} {'n':>7} {'sum':>13} {'min':>11} {'p50':>11} {'p90':>11} {'max':>11}")
    for label, stats in group["ms"].items():
        if not stats["n"]:
            continue
        values = " ".join(f"{stats[k]:11.6f}" for k in ("min", "p50", "p90", "max"))
        print(f"{label:<23} {stats['n']:7} {group['total_ns'][label] / 1e6:13.6f} {values}")


def print_summary(report):
    start = report["start_ns"] if report["start_ns"] is not None else "-inf"
    end = report["end_ns"] if report["end_ns"] is not None else "+inf"
    if "drag_windows_ns" in report:
        print("CLOCK_MONOTONIC ns ", len(report["drag_windows_ns"]), "drags by request End,",
              report["active_ns"], "ns active")
    else:
        print(f"CLOCK_MONOTONIC ns  [{start}, {end}) by request End")
    for key in ("log", "counts", "outcomes", "input_counts"):
        print(key, " ".join(f"{k}={v}" for k, v in report[key].items()))
    hz = report["host_completion_hz"]
    print("Host completions/s", hz if hz is not None else "unavailable", f"({report['rate_basis']})")
    low = report["host_completion_1pct_low_hz"]
    print("Host completions/s (1% low)", low if low is not None else "unavailable")
    for index, motion in enumerate(report.get("edge_motion", [])):
        print("Sampled window motion", index, json.dumps(motion))
    if "edge_summary" in report:
        print("Sampled window motion across drags", json.dumps(report["edge_summary"]))
    for key in ("confirmed_ms", "wait_by_state_ms", "async_ms", "adapter_ms", "input_ms"):
        if not report[key]:
            continue
        print(f"\n{key:<23} {'n':>7} {'mean':>11} {'p50':>11} {'p90':>11} {'p95':>11} {'p99':>11} {'max':>11}")
        for label, stats in report[key].items():
            values = "  unavailable"
            if stats["n"]:
                values = " ".join(f"{stats[k]:11.6f}" for k in ("mean", "p50", "p90", "p95", "p99", "max"))
            print(f"{label:<23} {stats['n']:7} {values}")
    if "adjacent" in report:
        pairs = report["adjacent"]
        print("\nadjacent", " ".join(f"{k}={v}" for k, v in pairs["counts"].items()))
        for key in ADJACENT_GROUPS:
            group = pairs[key]
            print(f"\n{key} pairs={group['pairs']} consecutive_seq={group['consecutive_seq']}"
                  f" wait_share_pct={group['wait_share_pct']}")
            for kind, phases in group["previous"].items():
                print("previous_" + kind, " ".join(f"{k}={v}" for k, v in phases.items()))
            print_adjacent_times(group)
            if "lane" in group:
                lane = group["lane"]
                print(f"same_thread pairs={lane['pairs']}")
                for kind in ("cpu", "engine", "readiness"):
                    if kind not in lane:
                        continue
                    table = lane[kind]
                    print(f"gap_{kind} pairs={table['pairs']}")
                    if kind == "readiness":
                        print(f"with_peer_pct={table['with_peer_pct']} mean_ready={table['mean_ready']}")
                    if "runs" in table:
                        print("total_runs", table["total_runs"], "runs_per_pair",
                              " ".join(f"{k}={v}" for k, v in table["runs"].items()))
                    if table["pairs"]:
                        print_adjacent_times(table)
    print()
    print(*report["notes"], sep="\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("log", type=Path, help="gpu-host.log or - for stdin")
    parser.add_argument("--boot-log", type=Path, help="same-session boot.log with SwapEnd and HID diagnostics")
    for name in ("start", "end"):
        group = parser.add_mutually_exclusive_group()
        group.add_argument("--" + name, type=seconds, dest=name, help="absolute monotonic seconds")
        group.add_argument("--" + name + "-ns", type=uint, dest=name, help="absolute monotonic nanoseconds")
    parser.add_argument("--drag", type=Path, action="append", help="select down/up seconds, repeat for disjoint drags")
    parser.add_argument("--edge-travel", type=uint, metavar="PX",
                        help="commanded distance in captured pixels for constant-speed drags with edge samples")
    parser.add_argument("--adjacent", action="store_true",
                        help="compare adjacent SwapEnd waits and same-thread gaps by surface ID (requires --boot-log)")
    parser.add_argument("--json", action="store_true", help="emit machine-readable summary")
    parser.add_argument("--timeline", action="store_true", help="include ordered requests and replies in JSON")
    args = parser.parse_args()
    if args.adjacent and not args.boot_log:
        parser.error("--adjacent requires --boot-log")
    if args.edge_travel is not None and (not args.drag or not args.edge_travel):
        parser.error("--edge-travel requires --drag and positive travel")
    start, end = args.start, args.end
    windows = []
    try:
        if args.drag:
            if start is not None or end is not None:
                parser.error("--drag cannot be combined with explicit bounds")
            drags = sorted((drag_bounds(p), p) for p in args.drag)
            windows = [bounds for bounds, _ in drags]
            if any(a >= b for a, b in windows):
                parser.error("each drag must end after it starts")
            if any(a < prev for (_, prev), (a, _) in zip(windows, windows[1:])):
                parser.error("drag windows must not overlap")
            start, end = windows[0][0], windows[-1][1]
        if start is not None and end is not None and end <= start:
            parser.error("end must be greater than start")
        with ExitStack() as stack:
            def opened(path):
                return stack.enter_context(path.open(encoding="utf-8", errors="replace"))
            stream = sys.stdin if str(args.log) == "-" else opened(args.log)
            boot = opened(args.boot_log) if args.boot_log else ()
            frames, records, inputs = read_log(stream, start, end, boot, adjacent=args.adjacent)
        if len(windows) > 1:
            frames = select_drags(frames, "end_ns", windows)
            inputs = select_drags(inputs, "enter_ns", windows)
        if args.edge_travel:
            gaps, after_empty = [], []
            per_drag = defaultdict(list)
            for event in inputs:
                i = event.get("drag_index", 0)
                if event["kind"] == "frame-hid" and event["done_ns"] < windows[i][1]:
                    per_drag[i].append(event)
            for events in per_drag.values():
                events.sort(key=lambda e: e["locked_ns"])
            motion = [edge_motion(path, bounds, args.edge_travel, gaps, per_drag[i], after_empty)
                      for i, (bounds, path) in enumerate(drags)]
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    if not records["requests"] and not inputs:
        parser.error(f"no valid frame records ({records['malformed']} malformed), enable gpu-host --trace-frames")
    report = summarize(frames, records, start, end, inputs, windows if len(windows) > 1 else ())
    if args.edge_travel:
        report["edge_motion"] = motion
        span = sum(b - a for a, b in windows)
        report["edge_summary"] = dict(
            changes_per_drag_s=sum(row["changes"] for row in motion) * 1e9 / span,
            change_interval_ms=distribution(gaps), change_1pct_low_hz=low_hz(gaps))
        if after_empty:
            report["edge_summary"]["lag_after_empty_ms"] = distribution(after_empty, include_min=True)
            report["notes"].append(
                "For consecutive HID records where the second saw an empty queue, compare the commanded "
                "position at the first enqueue lock to the first edge sample after the second enqueue. "
                "Requires one continuous pointer service. This signed difference in path time does not "
                "identify which event reached the application or measure its latency.")
        report["notes"].append(
            "Edge changes include the motion tail. Lag uses the last sampled position versus the commanded path. "
            "Capture cadence limits precision. No association to individual requests or scanout is implied.")
    if args.adjacent:
        report["adjacent"] = adjacent_stats(frames, args.timeline)
        report["notes"].extend([
            "Adjacent pairs A,B use consecutive recorded Ends within a drag. Missing records can hide requests.",
            "Previous replies are seen by A's RPC return, in (return, B entry], after B entry or unknown.",
            "Return to entry is A's RPC return to B's adapter entry. Other times except prev use B.",
            "Seen matches the observed reply. Wait share uses summed B post to seen across eligible pairs.",
            "Surface IDs and consecutive host sequence numbers do not establish content changes or GPU work.",
        ])
        if "lane" in report["adjacent"]["all"]:
            report["notes"].extend([
                "Lane gaps require adjacent SwapEnds with matching Linux PID and TID. Each table sums its own gaps.",
                "Thread CPU uses CLOCK_THREAD_CPUTIME_ID from A return to B entry. Wall and CPU samples can skew.",
                "Engine counters use entry snapshots. Engine wall includes compilation. Residuals do not isolate waits.",
            ])
            if "readiness" in report["adjacent"]["all"]["lane"]:
                report["notes"].append(
                    "Readiness weights dispatch snapshots by engine wall with known state. Mean ready includes "
                    "the running thread. Peer sum is thread time. Readiness does not prove independent work.")
    if args.timeline:
        report["timeline"] = frames
        report["input_timeline"] = inputs
    if args.json or args.timeline:
        json.dump(report, sys.stdout, indent=2)
        print()
    else:
        print_summary(report)


if __name__ == "__main__":
    main()
