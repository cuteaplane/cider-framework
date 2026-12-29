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
EXEC = re.compile(rb"spawn setexec ok path='[^']*/(WindowServer|loginwindow|SecurityAgent|Dock|Finder)'")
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


def cpu_sample(parent, latest):
    for pid in cider_pids(parent):
        try:
            fields = Path(f"/proc/{pid}/stat").read_bytes().rsplit(b") ", 1)[1].split()
        except OSError:
            continue
        # PID and start time distinguish reused PIDs. Exclude child CPU.
        latest[pid, fields[19]] = int(fields[11]) + int(fields[12])
    return round(sum(latest.values()) / os.sysconf("SC_CLK_TCK"), 3)


def memory_snapshot(parent, detailed):
    """Measure file-backed DSC ranges separately on instrumented runs."""
    sampled = missing = total = dirty = dsc = dsc_dirty = 0
    for pid in cider_pids(parent):
        try:
            data = Path(f"/proc/{pid}", "smaps" if detailed else "smaps_rollup").read_bytes()
        except OSError:
            missing += 1
            continue
        if not data:
            missing += 1
            continue
        sampled += 1
        if not detailed:
            total += int(re.search(rb"^Pss:\s+(\d+)", data, re.M)[1])
            dirty += int(re.search(rb"^Private_Dirty:\s+(\d+)", data, re.M)[1])
            continue
        cache = False
        for match in re.finditer(rb"^([a-f0-9]+-[a-f0-9]+ .*|Pss: +\d+|Private_Dirty: +\d+)", data, re.M):
            line = match[1]
            if line.startswith(b"Pss:"):
                size = int(line.split()[1])
                total += size
                if cache:
                    dsc += size
            elif line.startswith(b"Private_Dirty:"):
                size = int(line.split()[1])
                dirty += size
                if cache:
                    dsc_dirty += size
            else:
                cache = b"dyld_shared_cache_" in line
    result = dict(sampled=sampled, missing=missing, pss_kib=total if sampled else None,
                  private_dirty_kib=dirty if sampled else None)
    if detailed and sampled:
        result.update(dsc_pss_kib=dsc, dsc_private_dirty_kib=dsc_dirty)
    return result


def boot(args, mode):
    state = Path(tempfile.mkdtemp(prefix=f"cider-{mode}-", dir=args.output))
    print(state, flush=True)
    wrapper = state / "gpu-trace"
    wrapper.write_text('#!/bin/sh\n# SPDX-License-Identifier: GPL-3.0-or-later\n'
                       'exec "$CIDER_GPU_HOST" --trace-frames "$@"\n')
    wrapper.chmod(0o700)
    env = dict(os.environ, CIDER_NATIVE_LOOPS=mode, CIDER_NATIVE_LOOP_STATS=str(int(args.stats)),
               CIDER_GPU_HOST=str(args.gpu.resolve()), CIDER_GPU_DRAG_HZ="6", UNROSETTA2_TRACE_SPAWN="1")
    for key in ("CIDER_ARM64E_LAUNCHD_PROFILE", "CIDER_STATE_DIR", "UNROSETTA2_TRACE_SYSCALLS"):
        env.pop(key, None)
    cmd = [str(REPO / "scripts/run-macos27-arm64e-desktop.sh"), "--state", str(state),
           "--gpu-direct", "--panel-size", "1440x900", "--gpu", str(wrapper),
           "--cider", str(args.cider.resolve()), "--timeout", str(args.seconds)]
    log = state / "logs/boot.log"
    marks = {}
    memory = None
    cpu, samples = {}, {}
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
                            if found and found[1].decode() not in marks:
                                marks[found[1].decode()] = round((time.monotonic_ns() - start) / 1e9, 3)
                                print(marks, flush=True)
                time.sleep(0.05)
                elapsed = (time.monotonic_ns() - start) / 1e9
                if elapsed >= next_sample:
                    samples[round(elapsed, 2)] = cpu_sample(proc.pid, cpu)
                    next_sample += 2
                if args.memory_at and memory is None and elapsed >= args.memory_at:
                    memory = dict(at_s=round(elapsed, 3), **memory_snapshot(proc.pid, args.stats))
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    if proc.returncode not in (0, 124):
        raise SystemExit(f"boot failed ({proc.returncode}), see {state}/launcher.log")
    gpu = (state / "logs/gpu-host.log").read_bytes()
    frames = [int(m[1].split(b",")[-1]) for m in SHOWN.finditer(gpu)]
    if frames:
        marks["first_present"] = round((frames[0] - start) / 1e9, 3)
    latest = {}
    lines = log.read_bytes().splitlines()
    for line in lines:
        if b"[native-loop] host=" in line:
            sample = {k.decode(): int(v) for k, v in re.findall(rb"(\w+)=(\d+)", line)}
            if "host" in sample and "f3" in sample:
                latest[sample["host"]] = sample
    # Sparse snapshots are lower bounds. A killed process may have no final report.
    counters = {key: sum(x.get(key, 0) for x in latest.values()) for key in
                ("requests", "hits", "bytes", "ticks", "move", "fill", "threshold",
                 "budget", "mapping", "overlap", "site", "pattern", "backend", "jit_ns", "bridge_ns",
                 "m0", "m1", "m2", "m3", "f0", "f1", "f2", "f3", "shared_moves", "shared_bytes")}
    if latest:
        (state / "hosts.json").write_text(json.dumps(latest, indent=2) + "\n")
    (state / "cpu.json").write_text(json.dumps(samples, indent=2) + "\n")
    result = dict(mode=mode, shared_moves_enabled=mode == "libc" and env.get("CIDER_NATIVE_SHARED_MOVES") == "1",
                  stats=args.stats, seconds=args.seconds, status=proc.returncode,
                  stages_s=marks, shown=len(frames), reporting_hosts=len(latest), counters=counters,
                  memory=memory, sampled_cpu_s=list(samples.values())[-1] if samples else None,
                  execs=sum(b"spawn setexec ok" in line for line in lines),
                  waited_user_s=round(after.ru_utime - before.ru_utime, 3),
                  waited_system_s=round(after.ru_stime - before.ru_stime, 3))
    print(json.dumps(result), flush=True)
    (state / "summary.json").write_text(json.dumps(result, indent=2) + "\n")
    if args.stats and mode != "off" and not counters["hits"]:
        raise SystemExit(f"no confirmed {mode} replacement, see {log}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cider", required=True, type=Path)
    parser.add_argument("--gpu", required=True, type=Path)
    parser.add_argument("--output", type=Path, default=Path("/tmp"))
    parser.add_argument("--seconds", type=int, default=120)
    parser.add_argument("--stats", action="store_true")
    parser.add_argument("--memory-at", type=int, help="sample Cider process PSS once at this second")
    parser.add_argument("modes", nargs="+", choices=["off", "libc", "intel"])
    args = parser.parse_args()
    if args.seconds <= 0 or not args.output.is_absolute():
        parser.error("use a positive duration and an absolute tmpfs output directory")
    if args.memory_at is not None and not 0 < args.memory_at < args.seconds:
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
