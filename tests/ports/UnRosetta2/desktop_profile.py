#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the desktop wrapper without talking to the host power service."""

import os
from pathlib import Path
import signal
import subprocess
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
    while [[ $1 != /* ]]; do shift; done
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
             'echo ran; ' + action, "test", "two words"],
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
    for sig in (signal.SIGINT, signal.SIGTERM):
        ready = directory / "ready"
        stopped = directory / "stopped"
        with subprocess.Popen(
            [wrapper, "/bin/bash", "-c",
             "trap 'touch stopped; exit 0' TERM; touch ready; sleep 5"],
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
