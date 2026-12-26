#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare synthetic Darwin platform and arm64e return probes on Unicorn and Dynarmic.

Run after both runners can start: python3 -B tests/ports/UnRosetta2/platform.py
Override the build paths with --unicorn and --dynarmic. Tests use generated images
only. Successful returns test valid control flow, not the strength or enforcement
of pointer authentication.
"""

from __future__ import annotations

import argparse
import math
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import dynamic
import guest

ROOT = Path(__file__).resolve().parents[3]
OBSERVERS = ("x18", "get_cthread", "tpidrro_el0")
RETURNS = ("plain_ret", "pacibsp_autibsp_ret", "pacibsp_retab")
PLATFORM = 0x80000000
MRS_X9_TPIDRRO_EL0 = 0xD53BD069
PACIBSP = 0xD503237F
AUTIBSP = 0xD50323FF
RETAB = 0xD65F0FFF
RET = 0xD65F03C0


def tsd_probe(a: guest.Arm64, observer: str) -> None:
    # Two distinct, aligned guest addresses in a reserved stack frame. Do not
    # use host addresses or assume that the initial TSD happened to be zero.
    a.emit(0xD10083FF)  # sub sp, sp, #32
    for index, offset in enumerate((0, 16)):
        a.add_imm(19, 31, offset)
        a.mov_reg(0, 19)
        a.movz(3, 2)  # set cthread
        a.mov_const(16, PLATFORM)
        a.svc()
        if observer == "x18":
            a.cmp_reg(18, 19)
        elif observer == "get_cthread":
            # Never let a no-op getter pass by leaving the set argument in x0.
            a.movz(0, 0)
            a.movz(3, 3)
            a.mov_const(16, PLATFORM)
            a.svc()
            a.cmp_reg(0, 19)
        elif observer == "tpidrro_el0":
            a.emit(MRS_X9_TPIDRRO_EL0)
            a.cmp_reg(9, 19)
        else:
            raise ValueError(observer)
        a.b_cond(guest.COND_NE, f"bad{index}")
    a.add_imm(31, 31, 32)
    a.b("success")
    for index in range(2):
        a.label(f"bad{index}")
        guest.emit_exit(a, 81 + index)


def return_probe(a: guest.Arm64, kind: str) -> None:
    # Use a real call and a leaf with unchanged SP. The marker must be set
    # in the leaf and inspected at the continuation, not on the way in.
    a.movz(8, 0)
    a.adr(9, "leaf")
    a.emit(0xD63F0120)  # blr x9
    a.cmp_imm(8, 0x35)
    a.b_cond(guest.COND_EQ, "success")
    guest.emit_exit(a, 83)
    a.label("leaf")
    if kind != "plain_ret":
        a.emit(PACIBSP)
    a.movz(8, 0x35)
    if kind == "pacibsp_autibsp_ret":
        a.emit(AUTIBSP)
        a.emit(RET)
    elif kind == "pacibsp_retab":
        a.emit(RETAB)
    elif kind == "plain_ret":
        a.emit(RET)
    else:
        raise ValueError(kind)
    guest.emit_exit(a, 84)  # an unimplemented return must not fall into success


def images(name: str) -> tuple[bytes, bytes, bytes]:
    marker = f"ok:{name}\n".encode("ascii")
    a = guest.Arm64()
    if name in OBSERVERS:
        tsd_probe(a, name)
    else:
        return_probe(a, name)
    a.label("success")
    guest.emit_write_imm(a, 1, "marker", len(marker))
    guest.emit_exit(a, 0)
    a.label("marker")
    a.raw(marker)

    # The static runner accepts generic ARM64 only. Use dynamic mode with a
    # synthetic arm64e executable and a tiny dyld that jumps to its LC_MAIN.
    main = dynamic.build_macho_image(
        a.assemble(),
        [dynamic._lc_dylinker(dynamic.LC_LOAD_DYLINKER), dynamic._lc_main(dynamic.CODE_OFF)],
        filetype=dynamic.MH_EXECUTE, base=dynamic.MAIN_BASE,
        subtype=dynamic.CPU_SUBTYPE_ARM64E,
    )
    trampoline = guest.Arm64()
    trampoline.mov_const(16, dynamic.MAIN_BASE + dynamic.CODE_OFF)
    dynamic._br(trampoline, 16)
    dyld = dynamic.build_dyld_macho((), code=trampoline.assemble())
    return main, dyld, marker


def compare(name: str, engines: dict[str, Path], timeout: float) -> bool:
    app, dyld, expected = images(name)
    observations: dict[str, tuple[int, bytes]] = {}
    passed = True
    with tempfile.TemporaryDirectory(prefix=f"unrosetta2-{name}-") as tmp:
        for label, runner in engines.items():
            root = Path(tmp) / label
            for rel, blob in (("bin/app", app), ("usr/lib/dyld", dyld)):
                dest = root / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(blob)
            try:
                p = subprocess.run(
                    [str(runner), "--root", str(root), "--", "/bin/app"],
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
                    check=False,
                )
            except (subprocess.TimeoutExpired, OSError) as e:
                print(f"  {label}: {e}", file=sys.stderr)
                passed = False
                continue
            observations[label] = p.returncode, p.stdout
            if observations[label] != (0, expected):
                passed = False
                print(f"  {label}: exit={p.returncode}, stdout={p.stdout[:256]!r}, "
                      f"stderr tail={p.stderr[-512:]!r}", file=sys.stderr)
    if len(observations) == 2 and len(set(observations.values())) != 1:
        print(f"  backend mismatch on {name} (status/stdout)", file=sys.stderr)
        passed = False
    print(f"{'PASS' if passed else 'FAIL'} {name}", flush=True)
    return passed


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--unicorn", type=Path,
                     default=ROOT / "build/arm64-clang/unrosetta2/unrosetta2")
    cli.add_argument("--dynarmic", type=Path,
                     default=ROOT / "build/arm64-jit/unrosetta2/unrosetta2")
    cli.add_argument("--timeout", type=float, default=10, help="seconds per runner per probe")
    args = cli.parse_args()
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        cli.error("--timeout must be finite and positive")
    engines = {"unicorn": args.unicorn.resolve(), "dynarmic": args.dynarmic.resolve()}
    for label, path in engines.items():
        if not path.is_file() or not os.access(path, os.X_OK):
            cli.error(f"{label}: no executable runner at {path}")
    if engines["unicorn"].samefile(engines["dynarmic"]):
        cli.error("the two backend paths identify the same file")
    results = [compare(name, engines, args.timeout) for name in (*OBSERVERS, *RETURNS)]
    print(f"{sum(results)}/{len(results)} probes passed on both backends")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
