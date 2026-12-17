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
  programs (searched recursively for the real target names below).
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

## Built-in case wiring

The built-in table maps the plan's case names to the real repository targets,
paths and arguments:

| Case | Real target / command | Notes |
|---|---|---|
| `session` | `cider_session_test --self-test` | expects `N>0 passed, 0 failed`. |
| `inventory` | `fwprep inventory -root <root> -profile all` | resolves `fwprep` from `$CIDER_P2_FWPREP`, the build tree or `PATH`; optional `$CIDER_P2_EXPECT_BUILD` adds `-expect-build`, optional `$CIDER_P2_SESSION_DIR` adds `-session-dir`. The JSON report is parsed and validated (below). |
| `mach` | `mach_bootstrap_test` (+ optional `quarantine_381_test`) | multi-command case; `quarantine_381_test` runs when it exists in the build tree, absence is allowed. |
| `surface` | `intel_fb_test` + `surface_display_test` | multi-command case; uses only private `/tmp` state, no real guest root required. |
| `panel` | `panel` | headless protocol verifier; requires `0 failure(s)` and `0 failed test(s)`. |
| `pcm` | `cider_pcm_test` | requires a matching `RUN_ID:` marker. |
| `pipewire` | `cider_pipewire_test` | requires `RUN_ID:`; missing dev headers/runtime self-reports `77 BLOCKED`. |
| `alsa` | `cider_alsa_test` | requires `RUN_ID:`; missing dev headers/runtime self-reports `77 BLOCKED`. |
| `wayland` | `cider-panel-wayland --socket <panel_socket> --connect-retries 20 --retry-delay-ms 100` | only runs against an explicitly isolated compositor (see below); otherwise `77 BLOCKED`. |
| `qemu-boot` | `images/linux/run-qemu-boot.sh` | run via `/bin/bash`; artifacts in `<rundir>/qemu-boot` outside the repository; expects `RESULT: PASS qemu-boot token=... qemu_rc=0`. |
| `qemu-guest` | `images/linux/run-qemu-guest.sh` | run via `/bin/bash`; artifacts in `<rundir>/qemu-guest`; passes `--guest-root <root> --cold-boots 2`; expects `RESULT: PASS qemu-guest ... cold_boots=2`. |
| `audit` | `test_audit.py --check <this check>` | expects `AUDIT SELFTEST: ALL PASS (N subtests)`. |

`services`, `display` and `coreaudio` remain the root-dependent orchestration
cases (their real binaries are resolved by name when present).

## Multi-command cases

A case spec may carry `commands: [subspec, ...]` instead of a single program.
Subcommands run in order; a subcommand with `"optional": true` is skipped (not
failed) when its program is absent. The case status is `FAIL` if any subcommand
failed, else `BLOCKED` if any was blocked, else `PASS`. The report records a
combined `<case>.log` and the per-command log, checks, missing list and timing.

## Inventory report validation (`validator: inventory_report`)

The `fwprep inventory` stdout must be valid JSON with `root`, `ready` and a
non-empty `profiles` array. Validation rules:

- malformed/truncated JSON, unexpected trailing output, wrong schema, a report
  for a different root, a build mismatch, present-but-unusable/truncated/wrong
  architecture items, a `ready=true` report with a not-ready profile, or a
  dangerous/escaping symlink ⇒ **FAIL**;
- absent required items, missing launchd job caches or required unresolved
  dylib dependencies ⇒ **BLOCKED**, with the missing list carried into the
  report;
- all profiles ready with no required missing/errors/unresolved/dangerous
  symlinks ⇒ **PASS**;
- optional missing entries are reported by `fwprep` separately and do not
  block or fail the case.

## Isolated Wayland compositor

The ambient desktop `WAYLAND_DISPLAY` is **never** treated as a test
compositor. The `wayland` case is `BLOCKED` unless one of these explicit
selectors is provided and its socket exists:

- `CIDER_P2_WAYLAND_DISPLAY=<name>` (resolved under `XDG_RUNTIME_DIR`),
- `CIDER_P2_WAYLAND_SOCKET=<absolute socket path>`,
- `CIDER_P2_ISOLATED_WAYLAND=1` (opt in to the current `WAYLAND_DISPLAY`).

The selected display is passed as `WAYLAND_DISPLAY` to `cider-panel-wayland`.
The panel socket defaults to a unique per-run path under `/tmp` (safe
`sun_path` length) and can be overridden with `CIDER_P2_PANEL_SOCKET`. If
`CIDER_P2_PANEL_PRODUCER` is set to a shell command, it is started in its own
process group before the client with `CIDER_P2_PANEL_SOCKET` in its
environment; the driver waits up to 10 s for the socket to appear, runs the
client, and terminates the producer group afterwards. A missing compositor or
panel socket yields `77 BLOCKED`.

## QEMU external inputs

`qemu-boot` and `qemu-guest` require `qemu-system-x86_64` on `PATH` and
readable files at `$CIDER_P2_KERNEL` and `$CIDER_P2_INITRD`; `qemu-guest` also
requires `--root`. Missing inputs report `77 BLOCKED`. `$CIDER_P2_QEMU_ACCEL`
may be set to `tcg` or `kvm` to override the script default. Artifacts are
written under the run directory, never in the repository.

## Three-state contract

| Exit | Result | Meaning |
|---|---|---|
| `0` | `PASS` | A unique `run_id` was generated; every selected case passed with complete evidence (exit code, output match, run-id marker where required, all mandatory sub-checks present). |
| `1` | `FAIL` | Any case failed / crashed / timed out / produced the wrong output / reused stale logs (`run_id` mismatch or missing required marker) / skipped a mandatory check / a required test program is missing / the read-only source dir changed / inventory evidence is corrupt or invalid. **FAIL always dominates BLOCKED.** |
| `77` | `BLOCKED` | External material, SDK, dev package, isolated compositor or backend is missing. The report lists the missing items, the affected cases, and the results of the cases that did run — never an "all pass" for a blocked group. |

A case may also self-report `77` by exiting 77 with a `77 BLOCKED:` diagnostic
(as the Wayland client and audio backends do when their backend is absent).

## Case contract (what `check` validates)

For every case the driver requires:

1. the compiled test program exists (missing ⇒ **FAIL**; optional subcommands
   may be absent),
2. required external material is present (missing ⇒ **BLOCKED**),
3. the program exits with the expected code (default 0),
4. stdout matches the expected pattern when configured (non-zero check/test
   counts are required so zero-work output cannot pass),
5. if the program prints a `RUN_ID: <id>` line it must equal this run's
   `run_id`; programs that support the marker set `run_id_required` and fail
   when it is absent (stale/missing evidence ⇒ **FAIL**),
6. every id in the spec's `required_checks` must appear as a `CHECK: <id> PASS`
   line (a missing one means a mandatory item was skipped ⇒ **FAIL**),
7. an optional validator (for `inventory`, the parsed report rules above) must
   accept the output.

External material is probed from the host (`CIDER_P2_WAYLAND_*` isolated
compositor selectors, `pipewire`, `/dev/snd`/`aplay`, `qemu-system-x86_64`,
`CIDER_P2_KERNEL`/`CIDER_P2_INITRD`, and coreaudio binaries under `--root`).
Cases that need `--root` are `BLOCKED` until a guest-materials root is
supplied.

The per-case binary names are the `program_globs` (and `commands`) in
`builtin_registry()` in `check`; extend the glob list if a module ships under a
different target name. The driver never requires a case to write anywhere
except its own temp dirs.

## The `audit` self-test

```bash
ports/upstream/audit/phase2/check --build /tmp/cider-m2-audit-build audit
```

This runs the `audit` case, whose spec executes `test_audit.py`. It builds
throw-away fake cases in a temp dir, points `check` at them via
`--case-registry`, and asserts:

- conformance ⇒ **0 PASS** with a recorded unique `run_id` (and two runs get
  different `run_id`s);
- wrong output, wrong exit code, timeout (forced kill), stale-log `run_id`
  mismatch, missing required `run_id`, skipped mandatory check, missing
  required program, zero-check output, exit 77 without a `77 BLOCKED:`
  diagnostic, and an unexpected write to the read-only source dir ⇒ **1 FAIL**
  each;
- failing second subcommand in a multi-command case ⇒ **1 FAIL**, while an
  absent optional subcommand still passes;
- corrupt/wrong-schema inventory JSON, inventory errors or a dangerous symlink
  ⇒ **1 FAIL**; missing required inventory items ⇒ **77 BLOCKED**;
- missing external material ⇒ **77 BLOCKED**;
- FAIL together with BLOCKED ⇒ **1 FAIL** (FAIL dominates).

It prints `AUDIT SELFTEST: ALL PASS (N subtests)` and exits 0 when the driver
is behaving; the `audit` case spec keys on that line.

## Evidence

Each run creates `<work>/runs/<run_id>/` containing one `<case>.log` per case
(plus the combined log and subcommand logs for multi-command cases) and
`report.json` with: `run_id`, per-case `status`/`exit_code`/`duration_s`/
`reason`/`missing`/`checks`/`log`, the read-only snapshot diff, a summary, and
the aggregate `result`/`exit_code`. Logs are keyed by `run_id`; the driver never
reads a previous run's files, so stale evidence cannot be silently reused.
