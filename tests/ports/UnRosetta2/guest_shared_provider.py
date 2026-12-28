#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the standalone synthetic shared-provider regression (no engine/system files)."""
from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[3]

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cxx", default="c++")
    args = parser.parse_args()
    ports = ROOT / "ports"
    with tempfile.TemporaryDirectory(prefix="cider-shared-provider-") as tmp:
        binary = Path(tmp) / "probe"
        sources = [
            ROOT / "tests/ports/UnRosetta2/guest_shared_provider_test.cpp",
            ports / "arch/arm64/contract/guest_memory_provider.cpp",
            ports / "arch/arm64/contract/adapter.cpp",
            ports / "arch/arm64/vm/guest_memory.cpp",
            ports / "host/linux/vm/host_shared_buffer.cpp",
            ports / "host/linux/vm/shared_mapping_provider.cpp",
        ]
        subprocess.run([args.cxx, "-std=c++20", "-O1", "-Wall", "-Wextra",
                        "-Wpedantic", "-Werror", "-I", str(ports), "-I", str(ROOT / "kernel"),
                        *map(str, sources), "-o", str(binary)], check=True, timeout=120)
        return subprocess.run([str(binary)], check=False, timeout=20).returncode

if __name__ == "__main__":
    raise SystemExit(main())
