#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Split synchronous display waits in one gpu-host --trace-frames session.

Optionally join the same run's REIMS_VGPU_TRACE and translated boot.log.
All stages use Linux CLOCK_MONOTONIC. Output is JSON, with durations in ms
and optional per-frame timestamps and intervals in ns.
rpc_edges includes scheduling and host work outside the frame stamps.
rpc_outside_wait includes those edges. Neither measures pure IPC cost.
Adjacent samples charge only the second call. A reused surface ID and
an empty writer list cannot establish that pixels are unchanged.
"""

import argparse
from collections import Counter, defaultdict
from contextlib import ExitStack
import json
from pathlib import Path
import re
import runpy
import sys
from types import SimpleNamespace


# Share the existing full-session uniqueness checks, RPC containment, host
# reply selection and quantile definitions. No extra fields on old records.
ROOT = Path(__file__).resolve().parents[2]
ledger = SimpleNamespace(**runpy.run_path(str(ROOT / "scripts/unrosetta2-frame-report.py")))
RING = re.compile(r"(?:^|\s)frame-ring:\s*")
SOURCE = re.compile(r"(?:^|\s)frame-source:\s*")
SOURCE_FIELDS = ("serial", "cpu_gen", "registrations", "writer_queue", "writer_seq", "registered_ns")
RING_FIELDS = ("irq_ns", "service_ns", "read_ns", "dispatch_ns")
PRESENT, COMPLETE, IDCP = 6, 256, 0x49444350  # reims_graphics_wire.h, Host::kPresentCopied
REPLY_TYPES = {IDCP: "idcp", COMPLETE: "complete"}
CHECKS = ("ready", "fill", "signal", "writer")
DEVICE_EVENTS = {"r0take", "r0job", "r0jobdone", "r0post", "pshow", "pready", "pqueue", "pcheck"}


def unique(table, key, value, counts, error):
    if key in table:
        counts[error] += 1
        value = None
    table[key] = value


def host_lines(lines, rings, sources, counts):
    for line in lines:
        yield line  # Preserve the ledger's diagnostic line numbers.
        marker = SOURCE.search(line)
        if marker:
            try:
                fields = ledger.fields_of(line, marker)
                seq = ledger.uint(fields["seq"])
                row = {k: ledger.uint(fields[k]) for k in SOURCE_FIELDS}
                if not seq or not row["serial"] or bool(row["registrations"]) != bool(row["registered_ns"]):
                    raise ValueError
                unique(sources, seq, row, counts, "duplicate_source")
            except (ValueError, KeyError):
                counts["malformed_source"] += 1
            continue
        marker = RING.search(line)
        if not marker:
            continue
        try:
            fields = ledger.fields_of(line, marker)
            seq, kind = ledger.uint(fields["seq"]), fields["kind"]
            row = {k: ledger.uint(fields[k]) for k in RING_FIELDS}
            if not seq or kind not in ledger.REPLY_KIND.values():
                raise ValueError
            unique(rings, (seq, kind), row, counts, "duplicate_ring")
        except (ValueError, KeyError):
            counts["malformed_ring"] += 1


def device_stages(lines, wanted, counts):
    """Keep only selected sequence numbers. The trace can dwarf the host log."""
    events = defaultdict(dict)
    for line in lines:
        if " r0" not in line and " p" not in line:
            continue
        words = line.split()
        if len(words) < 3 or words[2] not in DEVICE_EVENTS:
            continue
        try:
            op = words[2]
            if op in ("pqueue", "pcheck"):
                if len(words) < 4:
                    raise ValueError
                seq = ledger.uint(words[3])
                if seq not in wanted:
                    continue
                record = events[seq]
                try:
                    stamp, thread = map(ledger.uint, words[:2])
                    a, b, c, d = map(ledger.uint, words[4:])
                    if not stamp or not thread:
                        raise ValueError
                    if op == "pqueue":
                        if c > 1 or d > 1:
                            raise ValueError
                        unique(record, op, (stamp, a, b, c, d), counts, "duplicate_device")
                    else:
                        if not a or b >= len(CHECKS) or (b != 3 and (c or d)):
                            raise ValueError
                        unique(record.setdefault(op, {}), a, (stamp, b, c, d), counts, "duplicate_device")
                except ValueError:
                    record["invalid_checks"] = True
                    raise
                continue
            stamp, thread = map(ledger.uint, words[:2])
            values = list(map(ledger.uint, words[3:]))
            if op in ("r0jobdone", "pshow"):
                (seq,) = values
                extra = thread
            elif op == "pready":
                cmd, seq = values
                if cmd not in REPLY_TYPES:
                    continue
                op = ("pready", REPLY_TYPES[cmd])
                extra = thread
            elif op == "r0job":
                cmd, seq = values
                if cmd != PRESENT:
                    continue
                extra = thread
            else:
                cmd, seq, extra = values
                if op == "r0take":
                    if cmd != PRESENT:
                        continue
                else:
                    if cmd not in REPLY_TYPES:
                        continue
                    op = REPLY_TYPES[cmd]
                    if extra > 1:
                        raise ValueError
            if seq in wanted:
                if not stamp or not thread:
                    raise ValueError
                unique(events[seq], op, (stamp, extra), counts, "duplicate_device")
        except ValueError:
            counts["malformed_device"] += 1
    return events


def readiness(result, events, counts, post, job, done, show):
    """Partition only the part of job_done_to_show covered by observed checks."""
    if not any(k in events for k in ("pqueue", "pcheck", "invalid_checks")):
        return
    checks = events.get("pcheck", {})
    if (events.get("invalid_checks") or not events.get("pqueue") or not checks or
            sorted(checks) != list(range(1, len(checks) + 1)) or not all(checks.values())):
        counts["incomplete_checks"] += 1
        return
    queued, ahead, writers, fill, signal = events["pqueue"]
    ordered = [checks[i] for i in range(1, len(checks) + 1)]
    if not job <= queued <= ordered[0][0] or not ordered[-1][0] <= show or ordered[-1][1] != 0:
        counts["invalid_checks"] += 1
        return
    # An earlier (short-circuit) condition can hide a later one. Durations
    # measure time to the next observed state, never independent GPU timers.
    allowed = (True, fill, signal, writers)
    if len({entry[2:] for entry in ordered if entry[1] == 3}) > writers:
        counts["invalid_checks"] += 1
        return
    for prev, cur in zip(ordered, ordered[1:]):
        if (prev[0] > cur[0] or not prev[1] or not allowed[prev[1]] or prev[1:] == cur[1:]):
            counts["invalid_checks"] += 1
            return
    floor = max(post, done)
    # A synchronous answer can be posted before the worker returns. Keep
    # the observations but never manufacture a zero-length parent sample.
    timed = "job_done_to_show" in result["intervals_ns"]
    durations = result["intervals_ns"] if timed else {}
    durations["before_queue"] = max(floor, queued) - floor
    durations["queue_to_check"] = max(floor, ordered[0][0]) - max(floor, queued)
    durations.update({f"check_{name}": 0 for name in CHECKS})
    changes = []
    for i, (stamp, reason, queue, writer) in enumerate(ordered):
        end = ordered[i + 1][0] if i + 1 < len(ordered) else show
        duration = max(floor, end) - max(floor, stamp)
        name = CHECKS[reason]
        durations[f"check_{name}"] += duration
        item = dict(at_ns=stamp, state=name)
        if timed:
            item["wait_ns"] = duration
        if reason == 3:
            item.update(queue=queue, writer=writer)
        changes.append(item)
    result["readiness"] = dict(queued_ns=queued, ahead=ahead, writers=writers,
                               fill=bool(fill), signal=bool(signal), changes=changes)
    counts["checks_matched" if timed else "checks_before_job_done"] += 1


def split(frame, rings, events, counts):
    seq = frame["seq"]
    kind = ledger.REPLY_KIND[frame["state"]]
    locked, post, observed = (frame[k] for k in ("locked_ns", "posted_ns", "observed_ns"))
    reply = frame["replies"].get(kind)
    if not (seq and reply and locked and post and post <= reply["seen_ns"] <= observed):
        counts["missing_or_invalid_reply"] += 1
        return None
    seen = reply["seen_ns"]
    stamps = dict(locked_ns=locked, posted_ns=post, observed_ns=observed, **reply)
    durations = dict(post_to_observed=observed - post, post_to_seen=seen - post,
                     seen_to_observed=observed - seen)
    result = dict(seq=seq, swap_id=frame["swap_id"], surface=frame["surface"], op=frame["op"], kind=kind,
                  end_ns=frame["end_ns"], stamps_ns=stamps, intervals_ns=durations)
    if "drag_index" in frame:
        result["drag_index"] = frame["drag_index"]
    call = frame.get("adapter")
    if call and call["host"]:
        counts["matched_swap_end"] += 1
        result["adapter"] = call
        durations["entry_to_rpc_return"] = call["return_ns"] - call["entry_ns"]
        outbound = frame["start_ns"] - call["call_ns"]
        inbound = call["return_ns"] - frame["end_ns"]
        durations.update(entry_to_call=call["call_ns"] - call["entry_ns"],
                         call_to_start=outbound, end_to_rpc_return=inbound,
                         rpc_edges=outbound + inbound,
                         start_to_locked=locked - frame["start_ns"],
                         locked_to_post=post - locked, observed_to_end=frame["end_ns"] - observed,
                         rpc_outside_wait=call["return_ns"] - call["call_ns"] - (observed - post))
    notify = reply["notify_ns"]
    if seen <= notify <= observed:
        durations.update(seen_to_notify=notify - seen, notify_to_observed=observed - notify)
    else:
        counts["no_ordered_notify"] += 1

    # Posted is after publication. A very fast device can take the request
    # earlier. Count only each stage's intersection with the actual wait.
    def span(name, begin, end):
        durations[name] = max(post, end) - max(post, begin)

    ring = rings.get((seq, kind))
    read = irq = 0
    if ring:
        raised, service, batch, dispatch = (ring[k] for k in RING_FIELDS)
        if locked <= batch <= dispatch <= seen and (
                (raised == service == 0) or locked <= raised <= service <= batch):
            read, irq = batch, raised
            stamps.update(ring)
            span("post_to_read", post, read)
            span("read_to_dispatch", read, dispatch)
            span("dispatch_to_seen", dispatch, seen)
            if irq:
                span("post_to_irq", post, irq)
                span("irq_to_service", irq, service)
                span("service_to_read", service, read)
            else:
                counts["no_covering_irq"] += 1
        else:
            counts["invalid_ring_order"] += 1
    else:
        counts["missing_ring"] += 1

    if events is None:
        return result
    # r0post is stamped *after* publishing the answer. It may race the
    # reader, and an async reply can even beat the end of the present job.
    keys = ("r0take", "r0job", "r0jobdone", kind)
    if not all(events.get(key) for key in keys):
        counts["incomplete_device"] += 1
        return result
    (take, obj), (job, worker), (done, finisher), (answer, raised) = (events[k] for k in keys)
    # r0take packs (display=0, iosurface_id) as a little-endian u64.
    if obj != frame["surface"] << 32 or worker != finisher or not locked <= take <= job <= done:
        counts["device_mismatch"] += 1
    elif not done <= answer <= seen:
        counts["unordered_device_reply"] += 1
        show = events.get("pshow")
        ready = events.get(("pready", kind))
        if (answer < done and answer <= seen and show and ready
                and job <= show[0] <= ready[0] <= answer):
            readiness(result, events, counts, post, job, done, show[0])
    else:
        stamps.update(take_ns=take, job_ns=job, job_done_ns=done, answer_ns=answer)
        result["device_raised"] = raised
        counts["device_matched"] += 1
        if take < post:
            counts["take_before_post_stamp"] += 1
        span("post_to_take", post, take)
        span("take_to_job", take, job)
        span("job", job, done)
        span("job_done_to_answer", done, answer)
        span("answer_to_seen", answer, seen)
        if read and answer <= read:
            span("answer_to_read", answer, read)
        if irq and answer <= irq:
            span("answer_to_irq", answer, irq)

        ready_key = ("pready", kind)
        if "pshow" not in events and ready_key not in events:
            return result  # Older traces have neither marker.
        if not events.get("pshow") or not events.get(ready_key):
            counts["incomplete_show_ready"] += 1
            return result
        show, ready = events["pshow"][0], events[ready_key][0]
        if not job <= show <= ready <= answer:
            counts["unordered_show_ready"] += 1
            return result
        counts["show_ready_matched"] += 1
        stamps.update(show_ns=show, ready_ns=ready)
        # show_ready can run inside the job. Keep full latencies separate
        # from the three pieces of the existing, wait-clipped interval.
        durations.update(job_to_show=show - job, show_to_ready_full=ready - show,
                         ready_to_answer_full=answer - ready)
        span("job_done_to_show", done, max(done, show))
        span("show_to_ready", max(done, show), max(done, ready))
        span("ready_to_answer", max(done, ready), answer)
        readiness(result, events, counts, post, job, done, show)
    return result


def shares(rows):
    """Sum on the same frames, even when a stage is absent on some of them."""
    totals, bases, counts = Counter(), Counter(), Counter()
    for row in rows:
        for key, value in row.items():
            totals[key] += value
            bases[key] += row["entry_to_rpc_return"]
            counts[key] += 1
    return {key: dict(n=counts[key], total_ns=total, entry_to_return_ns=bases[key],
                      percent=round(100 * total / bases[key], 3) if bases[key] else None)
            for key, total in totals.items() if key != "entry_to_rpc_return"}


def adjacent_sample(groups, previous, row):
    """Require consecutive host requests AND consecutive SwapEnds on one lane."""
    if not previous or not row or previous.get("drag_index") != row.get("drag_index"):
        return
    a, b = previous.get("adapter"), row.get("adapter")
    if not a or not b or previous["seq"] >= row["seq"] or a["return_ns"] > b["entry_ns"]:
        return
    gap = ledger.lane_gap(a, b)
    if gap is None:
        return
    group = "same_surface" if previous["surface"] == row["surface"] else "changed_surface"
    times = groups[group]
    interval = b["entry_ns"] - a["return_ns"]
    times["return_to_entry"].append(interval)
    before, after = previous.get("source"), row.get("source")
    if before and after and group == "same_surface":
        if before["serial"] != after["serial"]:
            times["reallocated_gap"].append(interval)
        elif before == after:
            times["unchanged_counters_gap"].append(interval)
        else:
            times["changed_counters_gap"].append(interval)
    if "cpu" in gap:
        times["gap_thread_cpu"].append(gap["cpu"]["thread_cpu"])
    for name in ("engine", "outside_engine", "compile"):
        if "engine" in gap:
            times["gap_" + name].append(gap["engine"][name])
    durations = row["intervals_ns"]
    for name in ("entry_to_rpc_return", "rpc_edges", "post_to_observed", "check_writer"):
        if name in durations:
            times[name].append(durations[name])
    if "readiness" in row:
        ready = row["readiness"]
        if not ready["ahead"] and not ready["writers"] and not ready["fill"] and not ready["signal"]:
            times["empty_queue_no_dependencies_rpc"].append(b["return_ns"] - b["call_ns"])


def report(host, boot=(), device=None, windows=(), timeline=False):
    rings, sources, counts = {}, {}, Counter()
    frames, records, _ = ledger.read_log(host_lines(host, rings, sources, counts), None, None, boot, adjacent=True)
    if windows:
        frames = ledger.select_drags(frames, "end_ns", windows)
    candidates = [f for f in frames if f["surface"] and ledger.confirmed(f)]
    counts.update(requests=len(frames), confirmed=len(candidates),
                  timeouts=sum(f["state"] == "pending" for f in frames))
    events = None
    if device is not None:
        events = device_stages(device, {f["seq"] for f in candidates}, counts)
    samples = defaultdict(lambda: defaultdict(list))
    rows, paired = [], []
    groups = defaultdict(lambda: defaultdict(list))
    previous = None
    for frame in frames:
        if not frame["surface"] or not ledger.confirmed(frame):
            previous = None
            continue
        row = split(frame, rings, None if events is None else events.get(frame["seq"], {}), counts)
        source = sources.get(frame["seq"])
        if row and source:
            if source["registered_ns"] <= frame["posted_ns"]:
                row["source"] = source
                counts["matched_source"] += 1
            else:
                counts["registration_after_post"] += 1
        adjacent_sample(groups, previous, row)
        previous = row
        if row:
            for key, duration in row["intervals_ns"].items():
                samples[row["kind"]][key].append(duration)
            if "adapter" in row:
                paired.append(row["intervals_ns"])
            if timeline:
                rows.append(row)
    result = dict(records=records, counts=counts, wait_ms={
        kind: {key: ledger.distribution(values) for key, values in stages.items()}
        for kind, stages in samples.items()})
    if groups:
        result["adjacent_lane_ms"] = {
            group: {key: dict(ledger.distribution(values), total_ns=sum(values))
                    for key, values in stages.items()} for group, stages in groups.items()}
    if paired:
        paired.sort(key=lambda r: r["entry_to_rpc_return"], reverse=True)
        tail = (len(paired) + 9) // 10
        result["entry_shares"] = dict(all=shares(paired), slowest_tenth=shares(paired[:tail]))
    if timeline:
        result["timeline"] = rows
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("--boot-log", type=Path)
    parser.add_argument("--reims", type=Path, help="same-session REIMS_VGPU_TRACE file")
    parser.add_argument("--drag", type=Path, action="append", default=[], help="repeat for disjoint gestures")
    parser.add_argument("--timeline", action="store_true", help="include confirmed frames with matching replies")
    args = parser.parse_args()
    try:
        windows = sorted(ledger.drag_bounds(path) for path in args.drag)
        if any(a >= b for a, b in windows) or any(a < p for (_, p), (a, _) in zip(windows, windows[1:])):
            parser.error("expected disjoint, positive drag intervals")
        with ExitStack() as stack:
            def opened(path):
                return stack.enter_context(path.open(encoding="utf-8", errors="replace"))
            data = report(opened(args.log), opened(args.boot_log) if args.boot_log else (),
                          opened(args.reims) if args.reims else None, windows, args.timeline)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    if not data["records"]["requests"]:
        parser.error("no frame requests, enable gpu-host --trace-frames")
    json.dump(data, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
