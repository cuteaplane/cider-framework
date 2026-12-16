#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Cider Framework Phase 1A A7: reusable runner acceptance script.

Validates a `cider` runner against the A7 static Mach-O fixtures with:
- exact stdout byte comparison
- exit-code checking (integer or non-zero rejection)
- per-launch timeout control
- repeated launch mode (including --loop-100 for the 100-launch acceptance)

Examples:
  python3 tests/ports/A7/expect.py --runner build/ports/runner/cider
  python3 tests/ports/A7/expect.py --runner build/ports/runner/cider --loop-100
  python3 tests/ports/A7/expect.py --runner build/ports/runner/cider --case errno_ret
  python3 tests/ports/A7/expect.py --runner build/ports/runner/cider --case unknown_syscall --expect-exit nonzero
  python3 tests/ports/A7/expect.py --runner build/ports/runner/cider --case negative
  python3 tests/ports/A7/expect.py --runner-cmd "build/ports/runner/cider {macho}" --loop-100
"""

from __future__ import annotations

import argparse
import dataclasses
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[2]
DEFAULT_MACHO_DIR = REPO_ROOT / "build" / "a7"
MAKE_MACHO = SCRIPT_DIR / "make_macho.py"


@dataclasses.dataclass(frozen=True)
class Case:
    name: str
    filename: str
    expected_stdout: bytes
    expected_exit: int | None  # None => any non-zero exit code
    description: str
    dynamic_stdout: str = ""  # e.g. "process_start" derives argv0 from the fixture path


CASES: dict[str, Case] = {
    "hello": Case(
        "hello",
        "hello_cider.macho",
        b"Hello, Cider\n",
        0,
        'static write(1, "Hello, Cider\\n", 13) + exit(0)',
    ),
    "errno_ret": Case(
        "errno_ret",
        "errno_ret.macho",
        b"",
        9,
        "write(-1, ...) triggers CF=1 with Darwin EBADF (9); guest exits with errno",
    ),
    "unknown_syscall": Case(
        "unknown_syscall",
        "unknown_syscall.macho",
        b"",
        78,
        "unknown BSD call 0x2000fff triggers CF=1 with Darwin ENOSYS (78); guest exits with errno",
    ),
    "six_regs": Case(
        "six_regs",
        "six_regs.macho",
        b"6regs ok\n",
        0,
        "6-register mmap(0,4096,3,0x1002,-1,0) succeeds and prints from mapped memory",
    ),
    "process_start": Case(
        "process_start",
        "process_start.macho",
        b"",
        0,
        "process-start ABI: reads [rsp]=argc and [rsp+8]=argv[0], writes argc/argv0, exit(0)",
        dynamic_stdout="process_start",
    ),
    "truncated": Case(
        "truncated",
        "truncated.macho",
        b"",
        None,
        "truncated Mach-O must be rejected",
    ),
    "arm64": Case(
        "arm64",
        "arm64.macho",
        b"",
        None,
        "arm64 Mach-O must be rejected as unsupported architecture/slice",
    ),
    "dylinker": Case(
        "dylinker",
        "dylinker.macho",
        b"",
        None,
        "Mach-O with LC_LOAD_DYLINKER must be rejected (unsupported interpreter)",
    ),
    "non_exec_entry": Case(
        "non_exec_entry",
        "non_exec_entry.macho",
        b"",
        None,
        "Mach-O with non-executable entry must be rejected",
    ),
    "bounds_violation": Case(
        "bounds_violation",
        "bounds_violation.macho",
        b"",
        None,
        "Mach-O with out-of-bounds segment must be rejected",
    ),
}

NEGATIVE_CASES = ["truncated", "arm64", "dylinker", "non_exec_entry", "bounds_violation"]


@dataclasses.dataclass
class RunResult:
    ok: bool
    timed_out: bool
    returncode: int | None
    stdout: bytes
    stderr: bytes
    elapsed: float
    cmd: list[str]
    reason: str = ""


def format_bytes(data: bytes, limit: int = 256) -> str:
    if len(data) > limit:
        return f"{data[:limit]!r}... ({len(data)} bytes, hex={data[:limit].hex()}...)"
    return f"{data!r} (hex={data.hex()})"


def parse_expect_exit(raw: str) -> int | str:
    value = raw.strip().lower()
    if value in ("nonzero", "non-zero", "any-nonzero"):
        return "nonzero"
    try:
        code = int(raw, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"expected integer exit code or 'nonzero', got {raw!r}"
        ) from exc
    if not 0 <= code <= 255:
        raise argparse.ArgumentTypeError(f"exit code out of range 0..255: {code}")
    return code


def ensure_fixtures(macho_dir: Path, filenames: list[str], no_generate: bool) -> None:
    missing = [name for name in filenames if not (macho_dir / name).is_file()]
    if not missing:
        return
    if no_generate:
        raise FileNotFoundError(
            f"missing fixture(s) in {macho_dir}: {', '.join(missing)} (re-run without --no-generate)"
        )
    print(
        f"A7: generating missing fixtures in {macho_dir} via {MAKE_MACHO.name}",
        file=sys.stderr,
    )
    proc = subprocess.run(
        [sys.executable, str(MAKE_MACHO), "--out-dir", str(macho_dir)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"make_macho.py failed (exit {proc.returncode}):\n{proc.stdout}\n{proc.stderr}"
        )
    still_missing = [name for name in filenames if not (macho_dir / name).is_file()]
    if still_missing:
        raise FileNotFoundError(
            f"make_macho.py did not produce: {', '.join(still_missing)}"
        )


def resolve_runner(args: argparse.Namespace) -> str:
    if args.runner and args.runner_cmd:
        raise ValueError("specify only one of --runner or --runner-cmd")
    if not args.runner and not args.runner_cmd:
        raise ValueError("one of --runner or --runner-cmd is required")
    if args.runner:
        candidate = args.runner
        path = Path(candidate)
        if path.is_file():
            if not (path.stat().st_mode & 0o111):
                raise PermissionError(f"runner is not executable: {candidate}")
            return str(path)
        resolved = shutil.which(candidate)
        if resolved:
            return resolved
        raise FileNotFoundError(f"runner not found: {candidate}")
    return args.runner_cmd


def build_command(args: argparse.Namespace, runner_spec: str, macho_path: Path) -> list[str]:
    if args.runner_cmd:
        tokens = shlex.split(runner_spec)
        if not tokens:
            raise ValueError("--runner-cmd is empty after shell splitting")
        replaced = False
        out: list[str] = []
        for token in tokens:
            if "{macho}" in token:
                out.append(token.replace("{macho}", str(macho_path)))
                replaced = True
            else:
                out.append(token)
        if not replaced:
            out.append(str(macho_path))
        return out
    return [runner_spec, str(macho_path)]


def run_once(
    cmd: list[str],
    expected_stdout: bytes,
    expected_exit: int | None,
    timeout: float,
) -> RunResult:
    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed = time.monotonic() - start
        stdout = exc.stdout if isinstance(exc.stdout, bytes) else b""
        stderr = exc.stderr if isinstance(exc.stderr, bytes) else b""
        return RunResult(
            ok=False,
            timed_out=True,
            returncode=None,
            stdout=stdout,
            stderr=stderr,
            elapsed=elapsed,
            cmd=cmd,
            reason=f"timeout after {timeout:.3f}s",
        )
    except OSError as exc:
        elapsed = time.monotonic() - start
        return RunResult(
            ok=False,
            timed_out=False,
            returncode=None,
            stdout=b"",
            stderr=b"",
            elapsed=elapsed,
            cmd=cmd,
            reason=f"failed to launch runner: {exc}",
        )

    elapsed = time.monotonic() - start
    reasons: list[str] = []
    if expected_exit is None:
        if proc.returncode == 0:
            reasons.append("expected non-zero exit code, got 0")
    elif proc.returncode != expected_exit:
        reasons.append(f"exit code {proc.returncode} != expected {expected_exit}")
    if proc.stdout != expected_stdout:
        reasons.append(
            f"stdout mismatch: got {format_bytes(proc.stdout)} expected {format_bytes(expected_stdout)}"
        )
    return RunResult(
        ok=not reasons,
        timed_out=False,
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
        elapsed=elapsed,
        cmd=cmd,
        reason="; ".join(reasons),
    )


def print_failure(case_name: str, iteration: int, total: int, res: RunResult, show_stderr: bool) -> None:
    loc = f"case={case_name} iteration={iteration}/{total}"
    if res.timed_out:
        print(f"[FAIL] {loc}: {res.reason}", file=sys.stderr)
    else:
        print(f"[FAIL] {loc}: {res.reason}", file=sys.stderr)
    print(f"       cmd: {' '.join(shlex.quote(c) for c in res.cmd)}", file=sys.stderr)
    print(f"       elapsed: {res.elapsed:.3f}s returncode: {res.returncode!r}", file=sys.stderr)
    print(f"       stdout: {format_bytes(res.stdout)}", file=sys.stderr)
    if show_stderr or res.stderr:
        stderr_text = res.stderr.decode("utf-8", errors="replace")
        if len(stderr_text) > 4096:
            stderr_text = stderr_text[:4096] + "...(truncated)"
        if stderr_text:
            print(f"       stderr:\n{stderr_text}", file=sys.stderr)


def run_case(
    case: Case,
    macho_path: Path,
    runner_spec: str,
    args: argparse.Namespace,
    expected_stdout: bytes,
    expected_exit: int | None,
    iterations: int,
) -> bool:
    cmd = build_command(args, runner_spec, macho_path)
    if not args.quiet:
        exp_exit_label = "nonzero" if expected_exit is None else str(expected_exit)
        print(
            f"case={case.name} fixture={macho_path.name} expected_exit={exp_exit_label} "
            f"expected_stdout={expected_stdout!r} timeout={args.timeout:.3f}s iterations={iterations}"
        )
    total_elapsed = 0.0
    for idx in range(1, iterations + 1):
        res = run_once(cmd, expected_stdout, expected_exit, args.timeout)
        total_elapsed += res.elapsed
        if not res.ok:
            print_failure(case.name, idx, iterations, res, args.show_stderr)
            return False
        if args.show_stderr and res.stderr:
            stderr_text = res.stderr.decode("utf-8", errors="replace")
            print(f"[stderr iter {idx}] {stderr_text.rstrip()}")
    if not args.quiet:
        avg_ms = (total_elapsed / iterations) * 1000.0
        print(
            f"PASS case={case.name} launches={iterations}/{iterations} "
            f"elapsed={total_elapsed:.3f}s avg={avg_ms:.2f}ms"
        )
    return True


def resolve_case_selection(args: argparse.Namespace) -> tuple[list[Case], Path]:
    macho_dir = Path(args.macho_dir)

    # Explicit --macho path overrides case filename.
    if args.macho:
        macho_path = Path(args.macho)
        matched = next((c for c in CASES.values() if c.filename == macho_path.name), None)
        if matched is not None:
            return [matched], macho_path
        if not any(
            value is not None
            for value in (args.expect_exit, args.expect_stdout, args.expect_stdout_hex)
        ):
            raise ValueError(
                f"custom --macho {macho_path.name!r} does not match a known A7 case; "
                "specify --expect-exit and/or --expect-stdout"
            )
        case = Case(
            name=macho_path.name,
            filename=macho_path.name,
            expected_stdout=b"",
            expected_exit=None,
            description="custom macho",
        )
        return [case], macho_path

    case_arg = args.case
    if case_arg == "negative":
        cases = [CASES[name] for name in NEGATIVE_CASES]
    elif case_arg == "all":
        cases = list(CASES.values())
    elif case_arg in CASES:
        cases = [CASES[case_arg]]
    else:
        valid = ", ".join(list(CASES.keys()) + ["negative", "all"])
        raise ValueError(f"unknown case {case_arg!r}; valid cases: {valid}")
    return cases, macho_dir


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate a Cider Phase 1A cider runner against A7 Mach-O fixtures."
    )
    parser.add_argument("--runner", help="Path to cider runner executable (invoked as RUNNER MACHO)")
    parser.add_argument(
        "--runner-cmd",
        help="Custom runner command template; {macho} is substituted (appended if absent)",
    )
    parser.add_argument(
        "--macho-dir",
        default=str(DEFAULT_MACHO_DIR),
        help=f"Directory containing generated fixtures (default: {DEFAULT_MACHO_DIR})",
    )
    parser.add_argument(
        "--case",
        default="hello",
        help="Preset case: hello, errno_ret, unknown_syscall, six_regs, process_start, "
        "truncated, arm64, dylinker, non_exec_entry, bounds_violation, negative, all (default: hello)",
    )
    parser.add_argument("--macho", help="Explicit Mach-O path (overrides --case fixture)")
    parser.add_argument(
        "--iterations",
        type=int,
        default=1,
        help="Number of sequential launches per case (default: 1)",
    )
    parser.add_argument(
        "--loop-100",
        action="store_true",
        help="Run 100 sequential launches (shorthand for --iterations 100)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Per-launch timeout in seconds (default: 10.0)",
    )
    parser.add_argument(
        "--expect-exit",
        type=parse_expect_exit,
        default=None,
        help="Override expected exit code: integer 0..255 or 'nonzero'",
    )
    parser.add_argument(
        "--expect-stdout",
        default=None,
        help="Override expected exact stdout text (UTF-8)",
    )
    parser.add_argument(
        "--expect-stdout-hex",
        default=None,
        help="Override expected exact stdout bytes as hex",
    )
    parser.add_argument(
        "--show-stderr",
        action="store_true",
        help="Show captured stderr even for passing runs",
    )
    parser.add_argument(
        "--no-generate",
        action="store_true",
        help="Fail if fixture files are missing instead of invoking make_macho.py",
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress passing status lines")
    args = parser.parse_args(argv)

    if args.timeout <= 0:
        print("error: --timeout must be > 0", file=sys.stderr)
        return 2
    if args.loop_100:
        iterations = 100
    else:
        iterations = args.iterations
    if iterations < 1:
        print("error: --iterations must be >= 1", file=sys.stderr)
        return 2

    try:
        runner_spec = resolve_runner(args)
        cases, macho_base = resolve_case_selection(args)
    except (ValueError, FileNotFoundError, PermissionError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    # Resolve fixture paths and auto-generate missing fixtures when appropriate.
    resolved: list[tuple[Case, Path]] = []
    if args.macho:
        explicit_path = Path(args.macho)
        ensure_fixtures(explicit_path.parent, [explicit_path.name], args.no_generate)
        resolved.append((cases[0], explicit_path))
    else:
        filenames = [c.filename for c in cases]
        try:
            ensure_fixtures(macho_base, filenames, args.no_generate)
        except (FileNotFoundError, RuntimeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        resolved = [(case, macho_base / case.filename) for case in cases]

    # Apply expectation overrides.
    override_stdout: bytes | None = None
    if args.expect_stdout is not None and args.expect_stdout_hex is not None:
        print("error: specify only one of --expect-stdout or --expect-stdout-hex", file=sys.stderr)
        return 2
    if args.expect_stdout is not None:
        override_stdout = args.expect_stdout.encode("utf-8")
    elif args.expect_stdout_hex is not None:
        try:
            override_stdout = bytes.fromhex(args.expect_stdout_hex)
        except ValueError as exc:
            print(f"error: invalid --expect-stdout-hex: {exc}", file=sys.stderr)
            return 2
    override_exit_provided = args.expect_exit is not None
    override_exit: int | None = None
    if isinstance(args.expect_exit, int):
        override_exit = args.expect_exit

    all_passed = True
    for case, macho_path in resolved:
        if override_stdout is not None:
            expected_stdout = override_stdout
        elif case.dynamic_stdout == "process_start":
            expected_stdout = (
                b"argc=1\nargv0=" + os.fsencode(str(macho_path)) + b"\n"
            )
        else:
            expected_stdout = case.expected_stdout
        if override_exit_provided:
            expected_exit = override_exit
        else:
            expected_exit = case.expected_exit
        passed = run_case(
            case,
            macho_path,
            runner_spec,
            args,
            expected_stdout,
            expected_exit,
            iterations,
        )
        if not passed:
            all_passed = False
            if len(resolved) == 1:
                break

    if not all_passed:
        print("A7 expect: FAILED", file=sys.stderr)
        return 1
    if not args.quiet:
        print(f"A7 expect: PASSED ({len(resolved)} case(s), {iterations} launch(es) each)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
