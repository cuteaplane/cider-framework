#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Opt-in macOS 27 GPU boot probes. Never enter credentials or automate login."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import resource
import subprocess
import tempfile
import time

REPO = Path(__file__).resolve().parents[3]
EXEC = re.compile(rb"spawn setexec ok path='[^']*/([^'/]+)' pid=(\d+)")
MILESTONES = {"WindowServer", "loginwindow", "SecurityAgent", "Dock", "Finder",
              "storagekitd", "diskarbitrationd"}
ENGINE = re.compile(rb"\[native-engine\] host=(\d+) pid=(\d+) path=(off|intel|libc)\b")
SHOWN = re.compile(rb"frame: op=present surface=[1-9]\d* .*state=shown result=0 ns=(\d+(?:,\d+){6})")


def cider_pids(parent):
    children = {}
    for line in subprocess.check_output(["ps", "-eo", "ppid=,pid=,comm="], text=True).splitlines():
        ppid, pid, name = line.split(maxsplit=2)
        children.setdefault(int(ppid), []).append((int(pid), name))
    pending = [parent]
    while pending:
        for pid, name in children.get(pending.pop(), []):
            pending.append(pid)
            if name == "cider":
                yield pid


def cpu_sample(parent, latest, identities, tracked):
    processes = {}
    for pid in cider_pids(parent):
        try:
            fields = Path(f"/proc/{pid}/stat").read_bytes().rsplit(b") ", 1)[1].split()
        except OSError:
            continue
        # PID and start time distinguish reused PIDs. Exclude child CPU.
        key = pid, fields[19]
        latest[key] = int(fields[11]) + int(fields[12])
        if key not in identities:
            try:
                line = next(s for s in Path(f"/proc/{pid}/status").read_bytes().splitlines()
                            if s.startswith(b"NSpid:"))
                identities[key] = int(line.split()[-1])
            except (OSError, StopIteration):
                continue
        host = identities[key]
        if host in tracked:
            processes[host] = latest[key]
    hz = os.sysconf("SC_CLK_TCK")
    # Multiple instances (e.g. UserEventAgent) must not overwrite one another.
    services = {}
    for host, ticks in processes.items():
        name = tracked[host]
        services[name] = services.get(name, 0) + ticks
    return (round(sum(latest.values()) / hz, 3),
            {k: v / hz for k, v in services.items()},
            {k: v / hz for k, v in processes.items()})


def memory_snapshot(parent, detailed):
    """Separate named JIT mappings and file-backed DSC on instrumented runs."""
    sampled = missing = total = dirty = rss = dsc = dsc_dirty = 0
    code = metadata = 0
    for pid in cider_pids(parent):
        try:
            data = Path(f"/proc/{pid}", "smaps" if detailed else "smaps_rollup").read_bytes()
        except OSError:
            missing += 1
            continue
        if not data:
            missing += 1
            continue
        if not detailed:
            fields = dict(re.findall(rb"^(Pss|Rss|Private_Dirty):\s+(\d+)", data, re.M))
            if len(fields) != 3:
                missing += 1
                continue
            sampled += 1
            total += int(fields[b"Pss"])
            dirty += int(fields[b"Private_Dirty"])
            rss += int(fields[b"Rss"])
            continue
        sampled += 1
        cache = jit_code = jit_meta = False
        for match in re.finditer(rb"^([a-f0-9]+-[a-f0-9]+ .*|(?:Pss|Rss|Private_Dirty): +\d+)", data, re.M):
            line = match[1]
            if line.startswith(b"Pss:"):
                size = int(line.split()[1])
                total += size
                if cache:
                    dsc += size
                elif jit_code:
                    code += size
                elif jit_meta:
                    metadata += size
            elif line.startswith(b"Rss:"):
                rss += int(line.split()[1])
            elif line.startswith(b"Private_Dirty:"):
                size = int(line.split()[1])
                dirty += size
                if cache:
                    dsc_dirty += size
            else:
                cache = b"dyld_shared_cache_" in line
                jit_code = line.endswith(b" [anon:a64:codecache]")
                jit_meta = b" [anon:a64:meta:" in line
    result = dict(sampled=sampled, missing=missing, pss_kib=total if sampled else None,
                  rss_kib=rss if sampled else None,
                  private_dirty_kib=dirty if sampled else None)
    if detailed and sampled:
        result.update(dsc_pss_kib=dsc, dsc_private_dirty_kib=dsc_dirty,
                      jit_code_pss_kib=code, jit_meta_pss_kib=metadata)
    return result


def loop_snapshots(lines):
    """Join each host's rule lines to the matching cumulative total."""
    latest, rules, pending = {}, {}, {}
    for line in lines:
        if b"[native-rule] host=" in line:
            m = re.search(rb"\[native-rule\] host=(\d+) pid=(\d+) path=(libc|intel) "
                          rb"rule=(\w+) (.+) snapshot=(\d+)$", line)
            if m:
                fields = {k.decode(): int(v) for k, v in re.findall(rb"(\w+)=(\d+)", m[5])}
                pending.setdefault(int(m[1]), {})[m[4].decode()] = dict(
                    fields, pid=int(m[2]), path=m[3].decode(), snapshot=int(m[6]))
        elif b"[native-loop] host=" in line:
            sample = {k.decode(): int(v) for k, v in re.findall(rb"(\w+)=(\d+)", line)}
            if "host" not in sample or "f3" not in sample:
                continue
            host = sample["host"]
            latest[host] = sample
            rules.pop(host, None)
            rows = pending.pop(host, {})
            # Do not carry partial or stale rule lines across execs or
            # truncated reports. Older engines still supply usable totals.
            if not rows or any(r["pid"] != sample.get("pid") or
                               r["snapshot"] != sample.get("requests") or
                               b" path=" + r["path"].encode() + b" " not in line
                               for r in rows.values()):
                continue
            if all(sum(r.get(key, 0) for r in rows.values()) == sample.get(key)
                   for key in ("requests", "hits", "bytes", "ticks")):
                rules[host] = rows
    return latest, rules


def log_summary(state):
    """Stream the traces. A long boot can produce gigabytes of unrelated lines."""
    shown, first, execs = 0, None, 0
    with (state / "logs/gpu-host.log").open("rb") as log:
        for line in log:
            for match in SHOWN.finditer(line):
                if first is None:
                    first = int(match[1].split(b",")[-1])
                shown += 1

    def records(log):
        nonlocal execs
        for line in log:
            if b"spawn setexec ok" in line:
                execs += 1
            if b"[native-" in line:
                yield line

    with (state / "logs/boot.log").open("rb") as log:
        latest, rules = loop_snapshots(records(log))
    return shown, first, execs, latest, rules


def boot(args, mode):
    report = Path(tempfile.mkdtemp(prefix=f"cider-{mode}-", dir=args.output))
    print(report, flush=True)
    if args.reports_only:
        # Only the newly created child is disposable. The output directory and
        # all sibling runs stay outside both the overlay and cleanup scope.
        with tempfile.TemporaryDirectory(dir=report, prefix="cider-") as tmp:
            run_probe(args, mode, Path(tmp), report)
    else:
        run_probe(args, mode, report, report)


def run_probe(args, mode, state, report):
    wrapper = state / "gpu-trace"
    wrapper.write_text('#!/bin/sh\n# SPDX-License-Identifier: GPL-3.0-or-later\n'
                       'exec "$CIDER_GPU_HOST" --trace-frames "$@"\n')
    wrapper.chmod(0o700)
    env = dict(os.environ, CIDER_NATIVE_LOOPS=mode, CIDER_NATIVE_LOOP_STATS="1" if args.stats else "identity",
               CIDER_GPU_HOST=str(args.gpu.resolve()), CIDER_GPU_DRAG_HZ="6", UNROSETTA2_TRACE_SPAWN="1")
    for key in ("CIDER_ARM64E_LAUNCHD_PROFILE", "CIDER_STATE_DIR", "UNROSETTA2_TRACE_SYSCALLS"):
        env.pop(key, None)
    cmd = [str(REPO / "scripts/run-macos27-arm64e-desktop.sh"), "--state", str(state),
           "--gpu-direct", "--panel-size", "1440x900", "--gpu", str(wrapper),
           "--cider", str(args.cider.resolve()), "--timeout", str(args.seconds)]
    if args.apfs_media:
        cmd.extend(["--apfs-media", str(args.apfs_media.resolve())])
    log = state / "logs/boot.log"
    marks = {}
    memory_samples = []
    memory_times = iter(sorted(set(args.memory_at)))
    next_memory = next(memory_times, None)
    cpu, samples = {}, {}
    guests, engines, identities, service_samples = {}, {}, {}, {}
    process_samples = {}
    next_sample = 2
    position = 0
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    with (state / "launcher.log").open("wb") as output:
        start = time.monotonic_ns()
        with subprocess.Popen(cmd, env=env, stdout=output, stderr=subprocess.STDOUT) as proc:
            while proc.poll() is None:
                if log.exists():
                    with log.open("rb") as f:
                        f.seek(position)
                        for line in f:
                            if not line.endswith(b"\n"):
                                break
                            position += len(line)
                            found = EXEC.search(line)
                            if found:
                                name = found[1].decode(errors="replace")
                                guests[int(found[2])] = name
                                if name in MILESTONES and name not in marks:
                                    marks[name] = round((time.monotonic_ns() - start) / 1e9, 3)
                                    print(marks, flush=True)
                            identity = ENGINE.search(line)
                            if identity:
                                engines[int(identity[1])] = (int(identity[2]), identity[3].decode())
                time.sleep(0.05)
                elapsed = (time.monotonic_ns() - start) / 1e9
                if elapsed >= next_sample:
                    tracked = {host: guests[pid] for host, (pid, _) in engines.items() if pid in guests}
                    at = round(elapsed, 2)
                    samples[at], service_samples[at], processes = cpu_sample(proc.pid, cpu, identities, tracked)
                    for host, seconds in processes.items():
                        pid, path = engines[host]
                        record = process_samples.setdefault(host, {"cpu_s": {}})
                        record.update(pid=pid, path=path, name=tracked[host])
                        record["cpu_s"][at] = seconds
                    next_sample += 2
                if next_memory is not None and elapsed >= next_memory:
                    at = time.monotonic_ns()
                    snapshot = memory_snapshot(proc.pid, args.stats)
                    memory_samples.append(dict(requested_s=next_memory,
                                               at_s=round((at - start) / 1e9, 3),
                                               scan_s=round((time.monotonic_ns() - at) / 1e9, 3),
                                               **snapshot))
                    next_memory = next(memory_times, None)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    if proc.returncode not in (0, 124):
        detail = (f"see {state}/launcher.log" if state == report else
                  "rerun without --reports-only to retain launcher.log")
        raise SystemExit(f"boot failed ({proc.returncode}), {detail}")
    # Every probe starts in a fresh cider-* directory. Check before
    # --reports-only removes the evidence of a leaked shared-memory file.
    shm = state / ".ikernel-shm"
    if shm.is_dir() and any(shm.iterdir()):
        raise SystemExit(f"desktop left shared-memory files after exit in {shm}")
    shown, first, execs, latest, rules = log_summary(state)
    if first is not None:
        marks["first_present"] = round((first - start) / 1e9, 3)
    if rules:
        (report / "rules.json").write_text(json.dumps(rules, indent=2) + "\n")
    # Sparse snapshots are lower bounds. A killed process may have no final report.
    counters = {key: sum(x.get(key, 0) for x in latest.values()) for key in
                ("requests", "hits", "bytes", "ticks", "move", "fill", "threshold",
                 "budget", "mapping", "overlap", "site", "pattern", "backend", "jit_ns", "bridge_ns",
                 "m0", "m1", "m2", "m3", "f0", "f1", "f2", "f3", "shared_moves", "shared_bytes")}
    if latest:
        (report / "hosts.json").write_text(json.dumps(latest, indent=2) + "\n")
    (report / "cpu.json").write_text(json.dumps(samples, indent=2) + "\n")
    (report / "services.json").write_text(json.dumps(service_samples, indent=2) + "\n")
    (report / "processes.json").write_text(json.dumps(process_samples, indent=2) + "\n")
    result = dict(mode=mode, shared_moves_enabled=mode == "libc" and env.get("CIDER_NATIVE_SHARED_MOVES") == "1",
                  stats=args.stats, seconds=args.seconds, status=proc.returncode,
                  apfs_media=bool(args.apfs_media),
                  engines=sum(path == mode for _, path in engines.values()),
                  stages_s=marks, shown=shown, reporting_hosts=len(latest), counters=counters,
                  memory=memory_samples[0] if memory_samples else None, memory_samples=memory_samples,
                  sampled_cpu_s=list(samples.values())[-1] if samples else None,
                  execs=execs,
                  waited_user_s=round(after.ru_utime - before.ru_utime, 3),
                  waited_system_s=round(after.ru_stime - before.ru_stime, 3))
    print(json.dumps(result), flush=True)
    (report / "summary.json").write_text(json.dumps(result, indent=2) + "\n")
    detail = f"see {log}" if state == report else f"see {report}/summary.json"
    if mode != "off" and not result["engines"] and not counters["hits"]:
        raise SystemExit(f"no {mode} engine enabled, {detail}")
    if args.stats and mode != "off" and not counters["hits"]:
        raise SystemExit(f"no confirmed {mode} replacement, {detail}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cider", required=True, type=Path)
    parser.add_argument("--gpu", required=True, type=Path)
    parser.add_argument("--apfs-media", type=Path, help="fwprep binary for a private APFS registry layer")
    parser.add_argument("--output", type=Path, default=Path("/tmp"))
    parser.add_argument("--reports-only", action="store_true",
                        help="keep JSON reports only, discard this run's temporary state and logs")
    parser.add_argument("--seconds", type=int, default=120)
    parser.add_argument("--stats", action="store_true")
    parser.add_argument("--memory-at", type=int, action="append", default=[],
                        help="sample Cider process memory at this second (repeatable)")
    parser.add_argument("modes", nargs="+", choices=["off", "libc", "intel"])
    args = parser.parse_args()
    if args.seconds <= 0 or not args.output.is_absolute():
        parser.error("use a positive duration and an absolute tmpfs output directory")
    if any(not 0 < at < args.seconds for at in args.memory_at):
        parser.error("sample memory between startup and timeout")
    if "intel" in args.modes and not os.getenv("CIDER_NATIVE_INTEL_DSC"):
        parser.error("Intel mode needs CIDER_NATIVE_INTEL_DSC")
    lock = Path(os.environ["XDG_RUNTIME_DIR"]) / "cider-arm27-boot.lock"
    for mode in args.modes:
        with lock.open("a") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            # Namespace teardown can leave processes alive briefly after timeout.
            deadline = time.monotonic() + 15
            while True:
                live = subprocess.run(["ps", "-C", "cider", "-C", "gpu-host", "-o", "stat="],
                                      capture_output=True, text=True)
                if live.returncode not in (0, 1) or live.stderr:
                    raise SystemExit("cannot check running desktops")
                if not any(row.strip() and not row.strip().startswith("Z")
                           for row in live.stdout.splitlines()):
                    break
                if time.monotonic() >= deadline:
                    raise SystemExit("another desktop is running")
                time.sleep(0.25)
            boot(args, mode)


if __name__ == "__main__":
    main()
