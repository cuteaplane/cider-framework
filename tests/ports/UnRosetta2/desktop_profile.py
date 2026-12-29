#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the desktop wrapper without talking to the host power service."""

import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

wrapper = Path(__file__).resolve().parents[3] / "scripts/with-desktop-performance.sh"
with tempfile.TemporaryDirectory() as tmp:
    directory = Path(tmp)
    control = directory / "powerprofilesctl"
    control.write_text("""#!/bin/bash
set -eu
case $1 in
  get) cat profile ;;
  list-holds) if [[ -f held ]]; then echo other; fi ;;
  set) echo "$2" >profile ;;
  launch)
    [[ $2 == --profile && $3 == performance ]]
    while [[ $1 != -- ]]; do shift; done
    shift
    echo performance >profile
    trap : TERM
    status=0
    "$@" || status=$?
    if [[ $(cat profile) == performance ]]; then echo balanced >profile; fi
    exit "$status" ;;
  *) exit 99 ;;
esac
""")
    control.chmod(0o755)
    env = dict(os.environ, PATH=f"{tmp}:/usr/bin:/bin", TMPDIR=tmp)

    def run(before, after, action=":", status=0):
        (directory / "profile").write_text(before)
        result = subprocess.run(
            [wrapper, "/bin/bash", "-c",
             'test "$(cat profile)" = performance && test "$1" = "two words" || exit 98; '
             'test "$2" = "-p" && test "$3" = "MemoryMax=4G" || exit 97; '
             'echo ran; ' + action, "test", "two words", "-p", "MemoryMax=4G"],
            env=env, cwd=tmp, capture_output=True, text=True, check=False)
        assert result.returncode == status, result
        assert result.stdout == ("" if status == 2 else "ran\n"), result
        assert (directory / "profile").read_text().strip() == after
        assert not any(item.is_dir() for item in directory.iterdir())
        (directory / "held").unlink(missing_ok=True)

    for original in ("balanced", "power-saver", "performance"):
        run(original, original)
        run(original, original, "exit 7", 7)
    run("power-saver", "balanced", "echo balanced >profile")
    run("power-saver", "balanced", "touch held")
    (directory / "held").touch()
    run("power-saver", "power-saver", status=2)

    # A terminal interrupt targets the whole foreground group. A supervisor
    # may instead signal just the wrapper. Both must stop the desktop before
    # the wrapper releases the hold and restores power-saver.
    # Publish readiness from the process that will wait. A shell spawning
    # sleep after touching ready can start it after the group received TERM.
    waiter = """
import signal
import time
from pathlib import Path

def stop(*_):
    Path("stopped").touch()
    raise SystemExit(0)

signal.signal(signal.SIGTERM, stop)
Path("ready").touch()
time.sleep(5)
"""
    for sig in (signal.SIGINT, signal.SIGTERM):
        ready = directory / "ready"
        stopped = directory / "stopped"
        with subprocess.Popen(
            [wrapper, sys.executable, "-I", "-c", waiter],
            env=env, cwd=tmp, start_new_session=True,
        ) as proc:
            for _ in range(200):
                if ready.exists() or proc.poll() is not None:
                    break
                time.sleep(0.01)
            assert ready.exists()
            if sig == signal.SIGINT:
                os.killpg(proc.pid, sig)
            else:
                proc.send_signal(sig)
            assert proc.wait(timeout=3) == 128 + sig
        assert stopped.exists()
        assert (directory / "profile").read_text().strip() == "power-saver"
        ready.unlink()
        stopped.unlink()
