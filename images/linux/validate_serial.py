#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host-side validator for structured Cider serial result lines (Phase 2 task G).

Reads the QEMU serial log and verifies the per-run random token, required test
results, keyword detail checks, and (for guest mode) the read-only image digest
reported by both host and guest.
"""
import argparse
import re
import sys

BOOT_TESTS = [
    "sud",
    "pagesize",
    "sigaltstack",
    "fork",
    "cider_help",
    "banner_once",
    "missing_image",
]

GUEST_TESTS = [
    "ro_digest_before",
    "ro_mount",
    "overlay_mount",
    "coldboot_isolation",
    "marker_write",
    "vm_uname_m",
    "vm_sh_exit7",
    "session_create",
    "cider_uname_m",
    "cider_sh_exit7",
    "ro_digest_after",
]


def parse_detail(detail):
    kv = {}
    for part in detail.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            if k not in kv:
                kv[k] = v
    return kv


def parse_lines(log_text, token, mode):
    errors = []
    results = {}
    boot_results = []
    wrong_token = []
    other_token_lines = []
    for raw in log_text.splitlines():
        line = raw.strip("\r")
        if line.startswith("CIDER_BOOT_RESULT "):
            fields = line.split(" ")
            kv = {}
            for f in fields[1:]:
                if "=" in f:
                    k, v = f.split("=", 1)
                    kv[k] = v
            if kv.get("token") != token:
                wrong_token.append(line)
            else:
                boot_results.append(kv)
        elif line.startswith("CIDER_RESULT "):
            # token=... mode=... test=... status=... detail=...
            m = re.match(
                r"^CIDER_RESULT token=(\S+) mode=(\S+) test=(\S+) status=(\S+) detail=(\S*)$",
                line,
            )
            if not m:
                errors.append("malformed CIDER_RESULT line: %s" % line[:160])
                continue
            tok, md, test, status, detail = m.groups()
            if tok != token:
                wrong_token.append(line)
                continue
            if md != mode:
                errors.append("mode mismatch in line: %s" % line[:160])
                continue
            if test in results:
                errors.append("duplicate CIDER_RESULT for test=%s" % test)
            results[test] = {
                "status": status,
                "detail": detail,
                "kv": parse_detail(detail),
            }
        elif "CIDER_BOOT_RESULT" in line or "CIDER_RESULT" in line:
            other_token_lines.append(line[:160])
    return results, boot_results, wrong_token, other_token_lines, errors


def check(cond, msg, errors):
    if not cond:
        errors.append(msg)
    return cond


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", required=True, choices=["boot", "guest"])
    ap.add_argument("--token", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--boot-index", type=int, default=1)
    ap.add_argument("--prev-marker", default="")
    ap.add_argument("--expected-host-digest", default="")
    ap.add_argument(
        "--allow-skip-macos",
        action="store_true",
        help="allow SKIP for cider_uname_m/cider_sh_exit7 (TCG commpage workaround)",
    )
    args = ap.parse_args()

    try:
        with open(args.log, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError as exc:
        print("VALIDATION FAIL token=%s cannot read log: %s" % (args.token, exc))
        return 1

    errors = []
    results, boot_results, wrong_token, stray, parse_errors = parse_lines(
        text, args.token, args.mode
    )
    errors.extend(parse_errors)
    if wrong_token:
        errors.append(
            "found %d structured line(s) with a different token (stale/spoofed output)"
            % len(wrong_token)
        )
    if stray:
        errors.append("found malformed token/result lines: %s" % stray[:2])

    required = BOOT_TESTS if args.mode == "boot" else GUEST_TESTS
    skip_allowed = {"cider_uname_m", "cider_sh_exit7"} if args.allow_skip_macos else set()
    for name in required:
        r = results.get(name)
        if r is None:
            errors.append("missing required test=%s" % name)
            continue
        if r["status"] == "SKIP" and name in skip_allowed:
            continue
        check(
            r["status"] == "PASS",
            "test=%s status=%s detail=%s" % (name, r["status"], r["detail"]),
            errors,
        )

    # Reject any unexpected FAIL result even if it is not in the required list.
    for name, r in results.items():
        if r["status"] == "FAIL":
            check(False, "test=%s reported FAIL detail=%s" % (name, r["detail"]), errors)

    if len(boot_results) != 1:
        errors.append(
            "expected exactly one CIDER_BOOT_RESULT for token, got %d"
            % len(boot_results)
        )
    if boot_results:
        br = boot_results[0]
        check(br.get("mode") == args.mode, "boot result mode mismatch: %r" % br, errors)
        check(br.get("status") == "PASS", "boot result status mismatch: %r" % br, errors)
        check(br.get("exit_code") == "0", "boot result exit_code mismatch: %r" % br, errors)
        check(br.get("failed") == "0", "boot result failed count non-zero: %r" % br, errors)
        if args.mode == "guest":
            check(
                br.get("boot") == str(args.boot_index),
                "guest boot result boot index mismatch: %r (expected %d)"
                % (br, args.boot_index),
                errors,
            )

    # Additional host-side detail assertions (defence in depth on top of the
    # driver's own pass/fail verdicts).
    if args.mode == "boot":
        h = results.get("cider_help", {}).get("kv", {})
        check(h.get("exit") == "0", "cider_help exit=%r" % h.get("exit"), errors)
        check(h.get("stdout_bytes") == "0", "cider_help stdout_bytes=%r" % h.get("stdout_bytes"), errors)
        check(h.get("banner") == "1", "cider_help banner=%r" % h.get("banner"), errors)
        check(h.get("usage") == "1", "cider_help usage=%r" % h.get("usage"), errors)
        b = results.get("banner_once", {}).get("kv", {})
        check(b.get("stderr_banner") == "1", "banner_once stderr_banner=%r" % b.get("stderr_banner"), errors)
        check(b.get("occurrences") == "1", "banner_once occurrences=%r" % b.get("occurrences"), errors)
        check(b.get("stdout_empty") == "1", "banner_once stdout_empty=%r" % b.get("stdout_empty"), errors)
        m = results.get("missing_image", {}).get("kv", {})
        check(m.get("nonzero") == "1", "missing_image nonzero=%r" % m.get("nonzero"), errors)
        check(m.get("stdout_bytes") == "0", "missing_image stdout_bytes=%r" % m.get("stdout_bytes"), errors)
        check(m.get("banner") == "1", "missing_image banner=%r" % m.get("banner"), errors)
        check(m.get("error") not in (None, "none"), "missing_image error=%r" % m.get("error"), errors)
        for probe in ("sud", "pagesize", "sigaltstack", "fork"):
            p = results.get(probe, {}).get("kv", {})
            check(p.get("exit") == "0", "probe %s exit=%r" % (probe, p.get("exit")), errors)
            check(
                p.get("probe", "").startswith("PROBE:%s:OK:" % probe),
                "probe %s output=%r" % (probe, p.get("probe")),
                errors,
            )
    else:
        u = results.get("vm_uname_m", {}).get("kv", {})
        check(u.get("out") == "x86_64", "vm_uname_m out=%r" % u.get("out"), errors)
        se = results.get("vm_sh_exit7", {}).get("kv", {})
        check(se.get("exit") == "7", "vm_sh_exit7 exit=%r" % se.get("exit"), errors)
        cu = results.get("cider_uname_m", {}).get("kv", {})
        if results.get("cider_uname_m", {}).get("status") == "PASS":
            check(cu.get("exit") == "0", "cider_uname_m exit=%r" % cu.get("exit"), errors)
            check(cu.get("out") == "x86_64", "cider_uname_m out=%r" % cu.get("out"), errors)
            check(cu.get("banner") == "1", "cider_uname_m banner=%r" % cu.get("banner"), errors)
        cs = results.get("cider_sh_exit7", {}).get("kv", {})
        if results.get("cider_sh_exit7", {}).get("status") == "PASS":
            check(cs.get("exit") == "7", "cider_sh_exit7 exit=%r (expected 7)" % cs.get("exit"), errors)
            check(cs.get("stdout_bytes") == "0", "cider_sh_exit7 stdout_bytes=%r" % cs.get("stdout_bytes"), errors)
            check(cs.get("banner") == "1", "cider_sh_exit7 banner=%r" % cs.get("banner"), errors)
        rm = results.get("ro_mount", {}).get("kv", {})
        check(rm.get("ro") == "1", "ro_mount ro=%r" % rm.get("ro"), errors)
        check(rm.get("write_errno") == "30", "ro_mount write_errno=%r (expected EROFS=30)" % rm.get("write_errno"), errors)
        om = results.get("overlay_mount", {}).get("kv", {})
        check(om.get("overlay") == "1", "overlay_mount overlay=%r" % om.get("overlay"), errors)
        mw = results.get("marker_write", {}).get("kv", {})
        check(mw.get("token") == args.token, "marker_write token=%r" % mw.get("token"), errors)
        check(mw.get("upper_present") == "1", "marker_write upper_present=%r" % mw.get("upper_present"), errors)
        check(mw.get("lower_present") == "0", "marker_write lower_present=%r" % mw.get("lower_present"), errors)
        ci = results.get("coldboot_isolation", {}).get("kv", {})
        check(ci.get("marker_absent") == "1", "coldboot_isolation marker_absent=%r" % ci.get("marker_absent"), errors)
        if args.boot_index > 1:
            check(
                ci.get("prev_marker_absent") == "1",
                "coldboot_isolation prev_marker_absent=%r detail=%s" % (ci.get("prev_marker_absent"), results.get("coldboot_isolation", {}).get("detail")),
                errors,
            )
            check(
                ci.get("prev_given") == "1",
                "coldboot_isolation prev_given=%r detail=%s" % (ci.get("prev_given"), results.get("coldboot_isolation", {}).get("detail")),
                errors,
            )
        bd = results.get("ro_digest_before", {}).get("kv", {})
        ad = results.get("ro_digest_after", {}).get("kv", {})
        gb = bd.get("digest", "").lower()
        ga = ad.get("digest", "").lower()
        check(bool(re.fullmatch(r"[0-9a-f]{64}", gb)), "ro_digest_before missing valid digest: %r" % gb, errors)
        check(bool(re.fullmatch(r"[0-9a-f]{64}", ga)), "ro_digest_after missing valid digest: %r" % ga, errors)
        check(gb == ga, "guest digest changed: before=%s after=%s" % (gb, ga), errors)
        check(ad.get("unchanged") == "1", "ro_digest_after unchanged=%r" % ad.get("unchanged"), errors)
        if args.expected_host_digest:
            exp = args.expected_host_digest.lower()
            check(gb == exp, "guest digest before (%s) != host image sha256 (%s)" % (gb, exp), errors)
            check(ga == exp, "guest digest after (%s) != host image sha256 (%s)" % (ga, exp), errors)

    passed = len(errors) == 0
    for name in required:
        r = results.get(name)
        if r:
            print("CHECK %-20s status=%-4s detail=%s" % (name, r["status"], r["detail"]))
    if not passed:
        for e in errors:
            print("VALIDATION-ERROR: %s" % e)
    print(
        "VALIDATION %s token=%s mode=%s tests=%d errors=%d"
        % ("PASS" if passed else "FAIL", args.token, args.mode, len(results), len(errors))
    )
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
