#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Stage the runtime without firmware and check the relocated executables."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile


def main(cmake, build, config, *programs):
    with tempfile.TemporaryDirectory(prefix="cider install ") as directory:
        root = Path(directory)
        env = os.environ.copy()
        env.pop("DESTDIR", None)
        subprocess.run([cmake, "--install", build, "--config", config, "--prefix",
                        str(root / "stage"), "--component", "CiderRuntime"], check=True, env=env)
        prefix = root / "relocated"
        (root / "stage").rename(prefix)
        actual = {p.name for p in (prefix / "bin").iterdir()}
        if actual != set(programs):
            raise RuntimeError(f"expected {programs}, installed {actual}")
        for path in prefix.rglob("*"):
            relative = path.relative_to(prefix)
            if path.is_symlink() or relative.parts[0] not in ("bin", "share"):
                raise RuntimeError(f"unexpected runtime file: {path}")
            if path.is_file() and relative.parts[0] == "share" and (
                relative.as_posix() != "share/cider/build.txt"
                and relative.parts[:3] != ("share", "licenses", "cider")
            ):
                raise RuntimeError(f"unexpected runtime file: {path}")
        for path in ("share/cider/build.txt", "share/licenses/cider/LICENSE"):
            if not (prefix / path).read_bytes():
                raise RuntimeError(f"empty runtime metadata: {path}")
        for program in programs:
            subprocess.run([prefix / "bin" / program, "--help"], cwd=root, check=True, timeout=10)


if __name__ == "__main__":
    main(*sys.argv[1:])
