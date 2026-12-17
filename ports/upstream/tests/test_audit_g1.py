#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Self-tests for the K8 audit harness (ports/upstream/audit/audit_g1.py).

Covers the negative cases the G1 audit must catch: a source copy under ports/,
a blob mismatch against upstream, and forbidden old-bridge link inputs.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "ports/upstream/audit"))

import audit_g1  # noqa: E402


class AuditHelpersTest(unittest.TestCase):
    def test_blob_hash_matches_git(self):
        manifest = json.loads(
            (REPO / "ports/upstream/manifest/upstream_manifest.json").read_text()
        )
        by_name = {s["name"]: s["upstream_blob_sha1"] for s in manifest["sources"]}
        for name in ("log.cpp", "ipc.cpp", "kevent.cpp"):
            self.assertEqual(
                audit_g1.git_blob_sha1(REPO / "kernel" / name),
                by_name[name],
                f"blob hash mismatch for {name}",
            )

    def test_upstream_tree_hash(self):
        self.assertEqual(
            audit_g1.git_tree_sha1(audit_g1.DEFAULT_UPSTREAM),
            audit_g1.UPSTREAM_KERNEL_TREE,
        )

    def test_symbol_matching(self):
        self.assertTrue(audit_g1.match_symbol("idroid::trap::bsd", "idroid::trap::bsd"))
        self.assertTrue(
            audit_g1.match_symbol(
                "idroid::trap::bsd(idroid::trap::Ctx&, int, unsigned long const*)",
                "idroid::trap::bsd",
            )
        )
        self.assertFalse(
            audit_g1.match_symbol("idroid::trap::bsd_name(int)", "idroid::trap::bsd")
        )
        self.assertFalse(
            audit_g1.match_symbol("idroid::ipc::mach_msg2", "idroid::ipc::mach_msg")
        )

    def test_forbidden_link_patterns(self):
        bad = [
            "/tmp/build/bridge/minimal/CMakeFiles/cider_bridge_minimal.dir/minimal_bridge.cpp.o",
            "/tmp/build/bridge/darwin/CMakeFiles/cider_bridge_darwin.dir/darwin_bridge.cpp.o",
            "/tmp/build/dyld-D3/foo.o",
            "/tmp/build/D4/bar.o",
            "libcider_runner_core.a",
        ]
        for text in bad:
            self.assertTrue(audit_g1.scan_forbidden(text, "test"), text)
        good = [
            "/tmp/build/upstream/CMakeFiles/cider_upstream_kernel_objs.dir/bsd.cpp.o",
            "/tmp/build/runner/libcider_runner_cli.a",
            "/tmp/build/arch/x86_64/threads/threads.cpp.o",
        ]
        for text in good:
            self.assertEqual(audit_g1.scan_forbidden(text, "test"), [], text)

    def test_source_copy_under_ports_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="k8-audit-neg-") as td:
            build = Path(td)
            copied = REPO / "ports/upstream/audit/README.md"  # exists but wrong name
            cc = [
                {
                    "directory": str(build),
                    "file": str(copied),
                    "command": "c++ -c " + str(copied),
                    "output": "CMakeFiles/cider_upstream_kernel_objs.dir/x.o",
                }
            ]
            (build / "compile_commands.json").write_text(json.dumps(cc))
            audit = audit_g1.Audit()
            audit_g1.check_sources(audit, REPO, build)
            statuses = {r["check"]: r["status"] for r in audit.results}
            self.assertEqual(statuses.get("sources.kernel_only"), "FAIL")
            self.assertEqual(statuses.get("sources.coverage"), "FAIL")


if __name__ == "__main__":
    unittest.main()
