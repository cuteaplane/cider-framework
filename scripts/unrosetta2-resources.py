#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Warm small System resources in observed order, outside the guest.

Based on x86Sim 30b7e3bc tools/launcher/core/src/services/prefetch.rs.
Only whole small resources are recorded. Like warm_early for tiny files, read
directly instead of mapping each one for a mincore query. Never publish data
to the guest or use a size match as authorization to reuse a snapshot.

Run scripts/run-macos27-arm64e-desktop.sh with CIDER_ARM64_RECORD_RESOURCES=1
and exercise the desktop. Keep the plan outside the source root and private.
Extract the first occurrence of each entry from the stopped session with
    awk '/^resource-v1 / && !seen[$0]++' "$STATE/logs/boot.log" > resources.plan
On the next boot set CIDER_ARM64_RESOURCE_PLAN to the absolute plan path.
See logs/resources.log for read totals. No path or guest data is cached here.
"""
import argparse
import os
import stat
import time

MIB = 1 << 20
MAX_FILES = 1024
MAX_BYTES = 32 * MIB
MAX_PLAN = 4 * MIB


def entries(plan):
    seen = set()
    budget = MAX_BYTES
    for line in plan.split(b'\n'):
        if not line.startswith(b'resource-v1 '):
            continue
        fields = line.split(b' ', 2)
        if len(fields) != 3 or len(fields[1]) > 7 or not fields[1].isdigit():
            continue
        size, path = int(fields[1]), fields[2]
        if not 0 < size <= min(budget, MIB) or len(path) > 1024 or path in seen:
            continue
        if not path.startswith(b'System/') or b'/Resources/' not in path:
            continue
        parts = path.split(b'/')
        if any(p in (b'', b'.', b'..') for p in parts) or any(c < 32 or c == 127 for c in path):
            continue
        seen.add(path)
        budget -= size
        yield parts, size
        if len(seen) == MAX_FILES or not budget:
            break


def read_one(root, parts, size):
    # Pin each component before walking further. A link, FIFO, device or
    # stale entry must not redirect or block this best-effort worker.
    fd = os.dup(root)
    try:
        for part in parts:
            child = os.open(part, os.O_PATH | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size != size:
            return False
        with open(f'/proc/self/fd/{fd}', 'rb', buffering=0) as source:
            return len(source.read(size)) == size
    finally:
        os.close(fd)


def warm(root, plan):
    start = time.monotonic()
    count = total = skipped = 0
    fd = os.open(root, os.O_PATH | os.O_DIRECTORY)
    try:
        for parts, size in entries(plan):
            if time.monotonic() - start > 15:
                break
            try:
                if read_one(fd, parts, size):
                    count += 1
                    total += size
                    continue
            except OSError:
                pass
            skipped += 1
    finally:
        os.close(fd)
    return count, total, skipped


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root')
    parser.add_argument('plan', help='resource-v1 lines from a previous boot log')
    args = parser.parse_args()
    os.nice(5)
    start = time.monotonic()
    fd = os.open(args.plan, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as source:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_PLAN:
            parser.error('expected a regular plan of at most 4 MiB')
        plan = source.read(MAX_PLAN)
    count, total, skipped = warm(args.root, plan)
    print(f'resources: files={count} bytes={total} skipped={skipped} '
          f'elapsed_ms={(time.monotonic() - start) * 1000:.1f}')


if __name__ == '__main__':
    main()
