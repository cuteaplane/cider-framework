# SPDX-License-Identifier: GPL-3.0-or-later
"""Link the ARM sysctl implementation into standalone host probes."""

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def darwin_info_inputs(compiler, workdir):
    # kern.bootuuid loads the IOKit registry, including its device and identity
    # setup. As in scripts/test-host.sh, discard unrelated kernel entry points.
    # Compile these separately with kernel flags, not the probe's -Wpedantic.
    kernel = ROOT / "kernel"
    modules = ("iokit", "device_id", "identity", "path", "darwin", "log",
               "gpu", "hostlink", "proc", "shm", "wifi")
    subprocess.run(
        [*compiler, "-std=gnu++20", "-pthread", "-fno-exceptions", "-fno-rtti",
         "-Wall", "-Wextra", "-Wno-unused-parameter", "-ffunction-sections", "-fdata-sections",
         "-I", kernel, "-c", *(kernel / f"{name}.cpp" for name in modules)],
        cwd=workdir, check=True, timeout=60,
    )
    # Only the numeric sysctl probe needs the process table and kernel clock.
    # Let the by-name-only Mach probe drop that path as well as unused kernel code.
    return ["-ffunction-sections", ROOT / "ports/arch/arm64/machine/darwin_info.cpp", "-Wl,--gc-sections",
            *(Path(workdir) / f"{name}.o" for name in modules)]
