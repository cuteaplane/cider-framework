#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Self-test for the Phase 2 acceptance driver (``check``).

The driver is only trustworthy if it actually *fails* a broken case.  This
suite drives the real ``check`` engine against artificially constructed
counter-examples and asserts the three-state outcome each time:

  * wrong output / wrong exit code            -> 1 FAIL
  * timeout (forced kill)                     -> 1 FAIL
  * stale log reuse (run_id mismatch)         -> 1 FAIL
  * skipped mandatory check item              -> 1 FAIL
  * missing required test program             -> 1 FAIL
  * unexpected write to the read-only source  -> 1 FAIL
  * missing external material                 -> 77 BLOCKED
  * FAIL + BLOCKED together                   -> 1 FAIL (FAIL dominates)

It also proves the happy path (a conforming case -> 0 PASS with a recorded
run_id) and that every run gets a fresh unique run_id.  Nothing here touches
the repository or the real macOS root; all fixtures live under a temp dir.

It prints ``AUDIT SELFTEST: ALL PASS (N subtests)`` on success and exits 0,
which is exactly what the ``audit`` case spec in ``check`` expects.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.realpath(__file__))
DEFAULT_CHECK = os.path.join(HERE, "check")


class Fixture:
    """One temp workspace with helpers to build fake cases + registries."""

    def __init__(self, base):
        self.base = base
        self.build = os.path.join(base, "build")
        self.progs = os.path.join(base, "progs")
        self.regs = os.path.join(base, "regs")
        self.runs = os.path.join(base, "runs")
        for d in (self.build, self.progs, self.regs, self.runs):
            os.makedirs(d, exist_ok=True)
        self._n = 0

    def program(self, body):
        self._n += 1
        path = os.path.join(self.progs, "prog%02d.py" % self._n)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("#!%s\n" % sys.executable)
            fh.write(body)
            if not body.endswith("\n"):
                fh.write("\n")
        os.chmod(path, 0o755)
        return path

    def registry(self, cases, available_external=None):
        self._n += 1
        path = os.path.join(self.regs, "reg%02d.json" % self._n)
        data = {"cases": cases}
        if available_external is not None:
            data["available_external"] = available_external
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        return path

    def run(self, check, registry, cases, root=None, label="run"):
        self._n += 1
        report = os.path.join(self.runs, "report%02d.json" % self._n)
        argv = [sys.executable, check, "--build", self.build,
                "--case-registry", registry, "--json-out", report]
        if root:
            argv += ["--root", root]
        argv += list(cases)
        env = os.environ.copy()
        env["CIDER_P2_WORK"] = self.runs
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(argv, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, env=env, timeout=180,
                              text=True)
        rep = None
        if os.path.isfile(report):
            with open(report, "r", encoding="utf-8") as fh:
                rep = json.load(fh)
        return proc.returncode, proc.stdout, rep


def _case_status(report, name):
    for c in (report or {}).get("cases", []):
        if c["name"] == name:
            return c
    return None


def _expect(cond, msg):
    if not cond:
        raise AssertionError(msg)


# --------------------------------------------------------------------------- #
# individual subtests
# --------------------------------------------------------------------------- #
def t_positive(fx, check):
    prog = fx.program(
        "import os\n"
        "print('RUN_ID: ' + os.environ.get('CIDER_P2_RUN_ID','NONE'))\n"
        "print('CHECK: a PASS')\n"
        "print('CHECK: b PASS')\n"
        "print('RESULT: PASS')\n")
    reg = fx.registry({"good": {
        "program": prog, "timeout": 30, "expected_exit": 0,
        "expected_stdout": "RESULT: PASS", "required_checks": ["a", "b"]}})
    rc, out, rep = fx.run(check, reg, ["good"], label="positive")
    _expect(rep is not None, "no report produced")
    _expect(rc == 0, "expected exit 0 PASS, got %r\n%s" % (rc, out))
    _expect(rep["result"] == "PASS", "report result %r != PASS" % rep["result"])
    _expect(rep["run_id"], "report missing run_id")
    c = _case_status(rep, "good")
    _expect(c and c["status"] == "PASS", "case not PASS: %r" % (c,))
    return rep["run_id"]


def t_wrong_output(fx, check):
    prog = fx.program("print('SOMETHING_WRONG')\n")
    reg = fx.registry({"w": {
        "program": prog, "timeout": 30, "expected_exit": 0,
        "expected_stdout": "EXPECTED_OK", "required_checks": []}})
    rc, out, rep = fx.run(check, reg, ["w"])
    _expect(rc == 1, "wrong output should be FAIL(1), got %r\n%s" % (rc, out))
    _expect(rep["result"] == "FAIL", "report result should be FAIL")
    _expect("does not match" in _case_status(rep, "w")["reason"],
            "reason should mention output mismatch: %r"
            % _case_status(rep, "w")["reason"])


def t_wrong_exit(fx, check):
    prog = fx.program("import sys\nprint('hi')\nsys.exit(3)\n")
    reg = fx.registry({"e": {
        "program": prog, "timeout": 30, "expected_exit": 0,
        "required_checks": []}})
    rc, out, rep = fx.run(check, reg, ["e"])
    _expect(rc == 1, "wrong exit should be FAIL(1), got %r\n%s" % (rc, out))
    reason = _case_status(rep, "e")["reason"]
    _expect("exit code 3" in reason, "reason should cite exit code: %r" % reason)


def t_timeout(fx, check):
    prog = fx.program("import time\ntime.sleep(30)\nprint('late')\n")
    reg = fx.registry({"slow": {
        "program": prog, "timeout": 1, "expected_exit": 0,
        "required_checks": []}})
    rc, out, rep = fx.run(check, reg, ["slow"])
    _expect(rc == 1, "timeout should be FAIL(1), got %r\n%s" % (rc, out))
    reason = _case_status(rep, "slow")["reason"]
    _expect("timeout" in reason.lower(), "reason should cite timeout: %r" % reason)


def t_stale_run_id(fx, check):
    # The case "reuses an old log": it reports a run_id that is not this run's.
    prog = fx.program(
        "print('RUN_ID: STALE-OLD-0001')\n"
        "print('CHECK: a PASS')\n"
        "print('RESULT: PASS')\n")
    reg = fx.registry({"stale": {
        "program": prog, "timeout": 30, "expected_exit": 0,
        "required_checks": ["a"]}})
    rc, out, rep = fx.run(check, reg, ["stale"])
    _expect(rc == 1, "stale run_id should be FAIL(1), got %r\n%s" % (rc, out))
    reason = _case_status(rep, "stale")["reason"]
    _expect("run_id mismatch" in reason, "reason should cite run_id mismatch: %r"
            % reason)


def t_skip_required(fx, check):
    prog = fx.program(
        "print('CHECK: a PASS')\n"
        "print('CHECK: b PASS')\n"          # mandatory 'c' never emitted
        "print('RESULT: PASS')\n")
    reg = fx.registry({"skip": {
        "program": prog, "timeout": 30, "expected_exit": 0,
        "required_checks": ["a", "b", "c"]}})
    rc, out, rep = fx.run(check, reg, ["skip"])
    _expect(rc == 1, "skipped required check should be FAIL(1), got %r\n%s"
            % (rc, out))
    reason = _case_status(rep, "skip")["reason"]
    _expect("skipped required check: c" in reason,
            "reason should cite skipped check c: %r" % reason)


def t_missing_program(fx, check):
    reg = fx.registry({"gone": {
        "program": os.path.join(fx.progs, "does_not_exist.py"),
        "timeout": 30, "expected_exit": 0, "required_checks": []}})
    rc, out, rep = fx.run(check, reg, ["gone"])
    _expect(rc == 1, "missing program should be FAIL(1), got %r\n%s"
            % (rc, out))
    reason = _case_status(rep, "gone")["reason"]
    _expect("missing required test program" in reason,
            "reason should cite missing program: %r" % reason)


def t_read_only_write(fx, check):
    root = os.path.join(fx.base, "ro-root")
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, "sentinel.txt"), "w", encoding="utf-8") as fh:
        fh.write("original\n")
    prog = fx.program(
        "import os\n"
        "root = os.environ.get('CIDER_P2_ROOT', '')\n"
        "with open(os.path.join(root, 'tampered.txt'), 'w') as fh:\n"
        "    fh.write('oops\\n')\n"
        "print('RESULT: PASS')\n")
    reg = fx.registry({"ro": {
        "program": prog, "timeout": 30, "expected_exit": 0,
        "expected_stdout": "RESULT: PASS", "required_checks": []}})
    rc, out, rep = fx.run(check, reg, ["ro"], root=root)
    _expect(rc == 1, "read-only write should be FAIL(1), got %r\n%s"
            % (rc, out))
    _expect(rep["result"] == "FAIL", "report result should be FAIL")
    viol = rep.get("read_only_violation", {})
    _expect(viol.get("total", 0) > 0, "report should record a read-only "
            "violation: %r" % viol)
    # the per-case driver itself never wrote; only the rogue case did, and the
    # run as a whole is a FAIL.
    return


def t_external_missing(fx, check):
    prog = fx.program("print('should not run')\n")
    reg = fx.registry({"ext": {
        "program": prog, "timeout": 30, "expected_exit": 0,
        "external": ["fancy-sdk"], "required_checks": []}},
        available_external=[])
    rc, out, rep = fx.run(check, reg, ["ext"])
    _expect(rc == 77, "missing external should be BLOCKED(77), got %r\n%s"
            % (rc, out))
    _expect(rep["result"] == "BLOCKED", "report result should be BLOCKED")
    c = _case_status(rep, "ext")
    _expect(c["status"] == "BLOCKED", "case not BLOCKED: %r" % (c,))
    _expect("fancy-sdk" in c["missing"], "missing list should include fancy-sdk: "
            "%r" % c["missing"])


def t_blocked_self_report(fx, check):
    prog = fx.program(
        "import sys\n"
        "print('77 BLOCKED: backend unavailable')\n"
        "sys.exit(77)\n")
    reg = fx.registry({"b77": {
        "program": prog, "timeout": 30, "expected_exit": 0,
        "required_checks": []}})
    rc, out, rep = fx.run(check, reg, ["b77"])
    _expect(rc == 77, "self-reported 77 should be BLOCKED(77), got %r\n%s"
            % (rc, out))
    _expect(_case_status(rep, "b77")["status"] == "BLOCKED",
            "case should be BLOCKED")


def t_fail_beats_blocked(fx, check):
    bad = fx.program("print('WRONG')\n")           # -> FAIL (output mismatch)
    ext = fx.program("print('should not run')\n")  # -> BLOCKED (external)
    reg = fx.registry({
        "bad": {"program": bad, "timeout": 30, "expected_exit": 0,
                "expected_stdout": "OK", "required_checks": []},
        "ext": {"program": ext, "timeout": 30, "expected_exit": 0,
                "external": ["fancy-sdk"], "required_checks": []},
    }, available_external=[])
    rc, out, rep = fx.run(check, reg, ["bad", "ext"])
    _expect(rc == 1, "FAIL must dominate BLOCKED -> exit 1, got %r\n%s"
            % (rc, out))
    _expect(rep["result"] == "FAIL", "report result should be FAIL")
    _expect(_case_status(rep, "bad")["status"] == "FAIL", "bad should FAIL")
    _expect(_case_status(rep, "ext")["status"] == "BLOCKED",
            "ext should still be recorded BLOCKED")
    summ = rep["summary"]
    _expect(summ["fail"] >= 1 and summ["blocked"] >= 1,
            "summary should count both fail and blocked: %r" % summ)


def t_unique_run_ids(fx, check, id1):
    prog = fx.program(
        "import os\n"
        "print('RUN_ID: ' + os.environ.get('CIDER_P2_RUN_ID','NONE'))\n"
        "print('RESULT: PASS')\n")
    reg = fx.registry({"u": {
        "program": prog, "timeout": 30, "expected_exit": 0,
        "expected_stdout": "RESULT: PASS", "required_checks": []}})
    rc, out, rep = fx.run(check, reg, ["u"])
    _expect(rc == 0, "second positive run should PASS, got %r\n%s"
            % (rc, out))
    id2 = rep["run_id"]
    _expect(id1 and id2 and id1 != id2,
            "run_id must be unique per run: %r vs %r" % (id1, id2))


def t_bogus_77_is_fail(fx, check):
    prog = fx.program("import sys\nsys.exit(77)\n")
    reg = fx.registry({"bogus": {
        "program": prog, "timeout": 30, "expected_exit": 0,
        "required_checks": []}})
    rc, out, rep = fx.run(check, reg, ["bogus"])
    _expect(rc == 1, "exit 77 without BLOCKED diagnostic should FAIL(1), "
            "got %r\n%s" % (rc, out))


def t_multi_command_pass(fx, check):
    one = fx.program(
        "import os\n"
        "print('RUN_ID: ' + os.environ.get('CIDER_P2_RUN_ID','NONE'))\n"
        "print('CHECK: a PASS')\n"
        "print('RESULT: PASS')\n")
    two = fx.program("print('second ok')\n")
    reg = fx.registry({"multi": {"commands": [
        {"name": "one", "program": one, "timeout": 30, "expected_exit": 0,
         "expected_stdout": "RESULT: PASS", "required_checks": ["a"]},
        {"name": "two", "program": two, "timeout": 30, "expected_exit": 0,
         "expected_stdout": "second ok", "required_checks": []},
    ]}})
    rc, out, rep = fx.run(check, reg, ["multi"])
    _expect(rc == 0, "multi-command PASS expected, got %r\n%s" % (rc, out))
    c = _case_status(rep, "multi")
    _expect(c and c["status"] == "PASS",
            "multi-command case not PASS: %r" % (c,))


def t_multi_command_second_fails(fx, check):
    one = fx.program("print('first ok')\n")
    two = fx.program("print('WRONG')\n")
    reg = fx.registry({"multi": {"commands": [
        {"name": "one", "program": one, "timeout": 30, "expected_exit": 0,
         "expected_stdout": "first ok", "required_checks": []},
        {"name": "two", "program": two, "timeout": 30, "expected_exit": 0,
         "expected_stdout": "second ok", "required_checks": []},
    ]}})
    rc, out, rep = fx.run(check, reg, ["multi"])
    _expect(rc == 1, "failing second command should FAIL(1), got %r\n%s"
            % (rc, out))
    c = _case_status(rep, "multi")
    _expect(c["status"] == "FAIL" and "two:" in c["reason"],
            "second command failure should be reported: %r" % (c,))


def t_optional_command_missing(fx, check):
    good = fx.program("print('ok')\n")
    reg = fx.registry({"multi": {"commands": [
        {"name": "req", "program": good, "timeout": 30, "expected_exit": 0,
         "expected_stdout": "ok", "required_checks": []},
        {"name": "opt", "optional": True,
         "program": os.path.join(fx.progs, "not_built.py"),
         "timeout": 30, "expected_exit": 0, "required_checks": []},
    ]}})
    rc, out, rep = fx.run(check, reg, ["multi"])
    _expect(rc == 0, "optional missing program should still PASS, got %r\n%s"
            % (rc, out))


def t_missing_run_id_required(fx, check):
    prog = fx.program("print('RESULT: PASS')\n")
    reg = fx.registry({"rid": {
        "program": prog, "timeout": 30, "expected_exit": 0,
        "expected_stdout": "RESULT: PASS", "run_id_required": True,
        "required_checks": []}})
    rc, out, rep = fx.run(check, reg, ["rid"])
    _expect(rc == 1, "missing required RUN_ID should be FAIL(1), got %r\n%s"
            % (rc, out))
    reason = _case_status(rep, "rid")["reason"]
    _expect("missing RUN_ID" in reason, "reason should cite missing RUN_ID: %r"
            % reason)


def t_zero_checks_rejected(fx, check):
    prog = fx.program("print('PCM TEST: 0 checks, 0 failed')\n")
    reg = fx.registry({"zero": {
        "program": prog, "timeout": 30, "expected_exit": 0,
        "expected_stdout": r"PCM TEST: [1-9]\d* checks, 0 failed",
        "required_checks": []}})
    rc, out, rep = fx.run(check, reg, ["zero"])
    _expect(rc == 1, "zero-check output should not PASS, got %r\n%s"
            % (rc, out))


def _inv_prog(fx, profile):
    body = (
        "import json, os\n"
        "root = os.environ.get('CIDER_P2_ROOT', '')\n"
        "prof = %s\n"
        "print(json.dumps({'root': root, 'ready': bool(prof.get('ready')), "
        "'profiles': [prof]}))\n" % repr(profile))
    return fx.program(body)


def _inv_profile(ready=True, missing=None, errors=None, unresolved=None,
                 symlinks=None, name="cli"):
    return {"profile": name, "ready": ready,
            "missing": list(missing or []), "errors": list(errors or []),
            "unresolved_dependencies": list(unresolved or []),
            "symlinks": list(symlinks or [])}


def _inv_root(fx):
    root = os.path.join(fx.base, "inv-root")
    os.makedirs(root, exist_ok=True)
    return root


def t_inventory_report_pass(fx, check):
    root = _inv_root(fx)
    prof = _inv_profile(ready=True)
    prog = _inv_prog(fx, prof)
    reg = fx.registry({"inv": {
        "program": prog, "timeout": 30, "requires_root": True,
        "expected_exit": 0, "validator": "inventory_report",
        "required_checks": []}})
    rc, out, rep = fx.run(check, reg, ["inv"], root=root)
    _expect(rc == 0, "ready inventory report should PASS, got %r\n%s"
            % (rc, out))


def t_inventory_report_corrupt(fx, check):
    root = _inv_root(fx)
    prog = fx.program("print('{not valid json')\n")
    reg = fx.registry({"inv": {
        "program": prog, "timeout": 30, "requires_root": True,
        "expected_exit": 0, "validator": "inventory_report",
        "required_checks": []}})
    rc, out, rep = fx.run(check, reg, ["inv"], root=root)
    _expect(rc == 1, "corrupt inventory report should FAIL(1), got %r\n%s"
            % (rc, out))
    _expect("not valid JSON" in _case_status(rep, "inv")["reason"],
            "reason should cite invalid JSON: %r"
            % _case_status(rep, "inv")["reason"])


def t_inventory_report_blocked(fx, check):
    root = _inv_root(fx)
    prof = _inv_profile(ready=False, missing=["/sbin/launchd"])
    prog = _inv_prog(fx, prof)
    reg = fx.registry({"inv": {
        "program": prog, "timeout": 30, "requires_root": True,
        "expected_exit": 0, "validator": "inventory_report",
        "required_checks": []}})
    rc, out, rep = fx.run(check, reg, ["inv"], root=root)
    _expect(rc == 77, "missing required items should BLOCK(77), got %r\n%s"
            % (rc, out))
    c = _case_status(rep, "inv")
    _expect(c["status"] == "BLOCKED" and "/sbin/launchd" in c["missing"],
            "missing list should carry /sbin/launchd: %r" % (c,))


def t_inventory_report_errors_fail(fx, check):
    root = _inv_root(fx)
    prof = _inv_profile(
        ready=False, missing=[],
        errors=[{"item": "dyld", "path": "usr/lib/dyld",
                 "reason": "wrong architecture"}])
    prog = _inv_prog(fx, prof)
    reg = fx.registry({"inv": {
        "program": prog, "timeout": 30, "requires_root": True,
        "expected_exit": 0, "validator": "inventory_report",
        "required_checks": []}})
    rc, out, rep = fx.run(check, reg, ["inv"], root=root)
    _expect(rc == 1, "inventory errors should FAIL(1), got %r\n%s"
            % (rc, out))


def t_inventory_report_dangerous_symlink(fx, check):
    root = _inv_root(fx)
    prof = _inv_profile(
        ready=False, missing=[],
        symlinks=[{"path": "usr/lib", "target": "/etc", "dangerous": True,
                   "reason": "escapes inspected root"}])
    prog = _inv_prog(fx, prof)
    reg = fx.registry({"inv": {
        "program": prog, "timeout": 30, "requires_root": True,
        "expected_exit": 0, "validator": "inventory_report",
        "required_checks": []}})
    rc, out, rep = fx.run(check, reg, ["inv"], root=root)
    _expect(rc == 1, "dangerous symlink should FAIL(1), got %r\n%s"
            % (rc, out))
    _expect("dangerous symlink" in _case_status(rep, "inv")["reason"],
            "reason should cite dangerous symlink: %r"
            % _case_status(rep, "inv")["reason"])


# --------------------------------------------------------------------------- #
def main():
    ap = argparse.ArgumentParser(description="Phase 2 acceptance driver self-test")
    ap.add_argument("--check", default=DEFAULT_CHECK,
                    help="path to the check driver under test")
    ap.add_argument("--keep", action="store_true", help="keep the temp workspace")
    args = ap.parse_args()

    check = os.path.abspath(args.check)
    if not os.path.isfile(check):
        print("AUDIT SELFTEST: FAIL - driver not found at %r" % check)
        return 2

    base = tempfile.mkdtemp(prefix="cider-p2h-selftest-")
    fx = Fixture(base)
    subtests = []
    failures = []

    def run(name, fn):
        try:
            result = fn()
            subtests.append((name, True, ""))
            print("[PASS] %s" % name)
            return result
        except AssertionError as exc:
            subtests.append((name, False, str(exc)))
            failures.append((name, str(exc)))
            print("[FAIL] %s\n        %s" % (name, exc))
            return None
        except Exception as exc:  # noqa: BLE001
            subtests.append((name, False, repr(exc)))
            failures.append((name, repr(exc)))
            print("[FAIL] %s\n        unexpected: %r" % (name, exc))
            return None

    print("Phase 2 acceptance driver self-test")
    print("  driver : %s" % check)
    print("  work   : %s" % base)
    print("-" * 64)

    id1 = run("positive-pass", lambda: t_positive(fx, check))

    run("wrong-output", lambda: t_wrong_output(fx, check))
    run("wrong-exit-code", lambda: t_wrong_exit(fx, check))
    run("timeout-force-kill", lambda: t_timeout(fx, check))
    run("stale-log-run-id-mismatch", lambda: t_stale_run_id(fx, check))
    run("skipped-mandatory-check", lambda: t_skip_required(fx, check))
    run("missing-required-program", lambda: t_missing_program(fx, check))
    run("unauthorized-source-write", lambda: t_read_only_write(fx, check))
    run("external-missing-blocked", lambda: t_external_missing(fx, check))
    run("blocked-self-report-77", lambda: t_blocked_self_report(fx, check))
    run("fail-dominates-blocked", lambda: t_fail_beats_blocked(fx, check))
    run("bogus-exit-77-is-fail", lambda: t_bogus_77_is_fail(fx, check))
    run("multi-command-pass", lambda: t_multi_command_pass(fx, check))
    run("multi-command-second-fails",
        lambda: t_multi_command_second_fails(fx, check))
    run("optional-command-missing",
        lambda: t_optional_command_missing(fx, check))
    run("missing-required-run-id",
        lambda: t_missing_run_id_required(fx, check))
    run("zero-checks-rejected", lambda: t_zero_checks_rejected(fx, check))
    run("inventory-report-pass",
        lambda: t_inventory_report_pass(fx, check))
    run("inventory-report-corrupt",
        lambda: t_inventory_report_corrupt(fx, check))
    run("inventory-report-blocked",
        lambda: t_inventory_report_blocked(fx, check))
    run("inventory-report-errors-fail",
        lambda: t_inventory_report_errors_fail(fx, check))
    run("inventory-report-dangerous-symlink",
        lambda: t_inventory_report_dangerous_symlink(fx, check))

    # uniqueness across two successive positive runs
    pid = run("positive-pass-2", lambda: t_positive(fx, check))
    if pid:
        run("unique-run-ids", lambda: t_unique_run_ids(fx, check, pid))

    print("-" * 64)
    total = len(subtests)
    failed = len(failures)
    if not args.keep:
        shutil.rmtree(base, ignore_errors=True)
    if failed:
        print("AUDIT SELFTEST: FAIL (%d/%d subtests failed)" % (failed, total))
        for name, msg in failures:
            print("  - %s: %s" % (name, msg))
        return 1
    print("AUDIT SELFTEST: ALL PASS (%d subtests)" % total)
    return 0


if __name__ == "__main__":
    sys.exit(main())
