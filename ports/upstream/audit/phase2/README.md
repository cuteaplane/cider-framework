# Phase 2 independent acceptance (`ports/upstream/audit/phase2/`)

Task H. This directory owns the Phase 2 acceptance driver and its self-test.
It never modifies other repository paths and only *reads* the guest materials
root; it writes its evidence under a temp work directory.

## Files

| File | Purpose |
|---|---|
| `check` | Executable Python 3 driver: runs selected cases, aggregates, writes a `run_id`-stamped JSON report, enforces the three-state exit contract and the read-only source-dir check. |
| `test_audit.py` | The `audit` self-test: drives `check` against artificial counter-examples and asserts every failure mode is caught. |
| `README.md` | This file. |

## Usage

```bash
check --build <DIR> [--root <DIR>] [--json-out <FILE>] <case> [<case> ...]
```

- `--build` — out-of-tree Phase 2 build directory that holds the compiled test
  programs (searched for the per-case binary names).
- `--root`  — read-only guest materials root (`CIDER_P2_ROOT`), snapshotted
  before/after the whole run; any change under it fails the run.
- `--json-out` — report path (default: `<work>/runs/<run_id>/report.json`).
- `--case-registry <FILE>` — replace the built-in case table with a JSON
  registry (used only by the self-test).
- `--work-dir <DIR>` / `$CIDER_P2_WORK` — where per-run logs + reports live
  (default `<tmp>/cider-p2h-audit`).
- `--list` — print the supported case names.

Supported case names:

```
session inventory mach surface panel pcm audit wayland pipewire alsa
qemu-boot services display coreaudio qemu-guest combined
```

Each case is independently runnable; `combined` expands to all the real
sub-cases in one run (plan budget 900 s). Example, matching plan section 5:

```bash
check=ports/upstream/audit/phase2/check
"$check" --build "$CIDER_P2_BUILD" session inventory mach surface panel pcm audit
"$check" --build "$CIDER_P2_BUILD" wayland pipewire alsa qemu-boot
"$check" --build "$CIDER_P2_BUILD" --root "$CIDER_P2_ROOT" services display coreaudio qemu-guest
"$check" --build "$CIDER_P2_BUILD" --root "$CIDER_P2_ROOT" combined
```

## Three-state contract

| Exit | Result | Meaning |
|---|---|---|
| `0` | `PASS` | A unique `run_id` was generated; every selected case passed with complete evidence (exit code, output match, run-id marker, all mandatory sub-checks present). |
| `1` | `FAIL` | Any case failed / crashed / timed out / produced the wrong output / reused stale logs (`run_id` mismatch) / skipped a mandatory check / a required test program is missing / the read-only source dir changed. **FAIL always dominates BLOCKED.** |
| `77` | `BLOCKED` | External material, SDK, dev package, compositor or backend is missing. The report lists the missing items, the affected cases, and the results of the cases that did run — never an "all pass" for a blocked group. |

A case may also self-report `77` by exiting 77 with a `77 BLOCKED:` diagnostic
(as the Wayland client does when no compositor is present).

## Case contract (what `check` validates)

For every case the driver requires:

1. the compiled test program exists (missing ⇒ **FAIL**),
2. required external material is present (missing ⇒ **BLOCKED**),
3. the program exits with the expected code (default 0),
4. stdout matches the expected pattern when configured,
5. if the program prints a `RUN_ID: <id>` line it must equal this run's
   `run_id` (a different value means a stale log was reused ⇒ **FAIL**),
6. every id in the spec's `required_checks` must appear as a `CHECK: <id> PASS`
   line (a missing one means a mandatory item was skipped ⇒ **FAIL**).

External material is probed from the host (`WAYLAND_DISPLAY`, `pipewire`,
`/dev/snd`/`aplay`, `qemu-system-x86_64`, `CIDER_P2_KERNEL`/`CIDER_P2_INITRD`,
and coreaudio binaries under `--root`). Cases that need `--root` are `BLOCKED`
until a guest-materials root is supplied.

The per-case binary names are the `program_globs` in `builtin_registry()` in
`check`; extend the glob list if a module ships under a different target name.
The driver never requires a case to write anywhere except its own build tree.

## The `audit` self-test

```bash
ports/upstream/audit/phase2/check --build /tmp/cider-p2h-test audit
```

This runs the `audit` case, whose spec executes `test_audit.py`. It builds
throw-away fake cases in a temp dir, points `check` at them via
`--case-registry`, and asserts:

- conforming case ⇒ **0 PASS** with a recorded unique `run_id` (and two runs get
  different `run_id`s);
- wrong output, wrong exit code, timeout (forced kill), stale-log `run_id`
  mismatch, skipped mandatory check, missing required program, and an
  unexpected write to the read-only source dir ⇒ **1 FAIL** each;
- missing external material ⇒ **77 BLOCKED**;
- FAIL together with BLOCKED ⇒ **1 FAIL** (FAIL dominates).

It prints `AUDIT SELFTEST: ALL PASS (N subtests)` and exits 0 when the driver
is behaving; the `audit` case spec keys on that line.

## Evidence

Each run creates `<work>/runs/<run_id>/` containing one `<case>.log` per case
and `report.json` with: `run_id`, per-case `status`/`exit_code`/`duration_s`/
`reason`/`missing`/`checks`/`log`, the read-only snapshot diff, a summary, and
the aggregate `result`/`exit_code`. Logs are keyed by `run_id`; the driver never
reads a previous run's files, so stale evidence cannot be silently reused.
