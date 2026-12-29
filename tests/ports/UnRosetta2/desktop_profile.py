#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the desktop wrapper without talking to the host power service."""

import os
from pathlib import Path
import subprocess
import tempfile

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
