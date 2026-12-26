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
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(
            (REPO / "ports/upstream/manifest/upstream_manifest.json").read_text()
        )
        cls.upstream = audit_g1.DEFAULT_UPSTREAM

    def test_canonical_manifest_lock(self):
        audit = audit_g1.Audit()
        self.assertEqual(audit_g1.load_manifest(audit, REPO, self.upstream), self.manifest)
        self.assertEqual(audit.final_status(), 0)

    def test_blob_hash_matches_git(self):
        # Verify the hashing helper against actual Git regardless of whether
        # a source is an upstream-identical or documented patched unit.
        # The locked hash must agree with the current file only for direct.
        for row in self.manifest["sources"]:
            path = REPO / row["path"]
            cp = audit_g1.run(["git", "-C", str(REPO), "hash-object", "--", str(path)])
            self.assertEqual(cp.returncode, 0, cp.stderr)
            self.assertEqual(audit_g1.git_blob_sha1(path), cp.stdout.strip(), row["name"])
            if row["classification"] == "direct":
                self.assertEqual(cp.stdout.strip(), row["upstream_blob_sha1"], row["name"])

    def test_upstream_tree_hash(self):
        # The local read-only checkout is not necessarily at the current
        # upstream lock. First verify the exact locked tree and all unit blobs.
        commit = self.manifest["upstream_commit"]
        tree, blobs = audit_g1.git_commit_kernel_blobs(REPO, "git", commit)
        if blobs is None:
            tree, blobs = audit_g1.git_commit_kernel_blobs(self.upstream.parent, "git", commit)
        self.assertEqual(tree, self.manifest["upstream_kernel_tree"])
        self.assertIsNotNone(blobs)
        for row in self.manifest["sources"]:
            self.assertEqual(blobs[row["name"]], row["upstream_blob_sha1"], row["name"])

    def test_read_only_checkout_tree_hash(self):
        if not self.upstream.is_dir():
            self.skipTest("local read-only checkout unavailable; exact lock checked separately")
        cp = audit_g1.run(["git", "-C", str(self.upstream.parent), "rev-parse", "HEAD:kernel"])
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertEqual(audit_g1.git_tree_sha1(self.upstream), cp.stdout.strip())

    def test_direct_blob_drift_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="k8-audit-blob-") as td:
            root = Path(td) / "repo"
            upstream = Path(td) / "upstream"
            (root / "kernel").mkdir(parents=True)
            upstream.mkdir()
            name = "example.cpp"
            original = upstream / name
            original.write_text("int original() { return 1; }")
            (root / "kernel" / name).write_text("int original() { return 2; }")
            manifest = {
                "upstream_kernel_tree": audit_g1.git_tree_sha1(upstream),
                "upstream_commit": self.manifest["upstream_commit"],
                "downstream_baseline_commit": self.manifest["downstream_baseline_commit"],
                "policy": {"min_byte_identical_cpp": 1},
                "sources": [{"name": name, "classification": "direct",
                             "upstream_blob_sha1": audit_g1.git_blob_sha1(original)}],
            }
            audit = audit_g1.Audit()
            audit_g1.check_blob_hashes(audit, root, upstream, manifest)
            statuses = {r["check"]: r["status"] for r in audit.results}
            self.assertEqual(statuses.get("blob.direct_unmodified"), "FAIL")
            self.assertEqual(statuses.get("blob.unchanged_count"), "FAIL")
            self.assertEqual(audit.final_status(), 1)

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
            audit_g1.check_sources(audit, REPO, build, self.upstream, self.manifest)
            statuses = {r["check"]: r["status"] for r in audit.results}
            self.assertEqual(statuses.get("sources.kernel_only"), "FAIL")
            self.assertEqual(statuses.get("sources.coverage"), "FAIL")

    def test_independent_adapter_and_copy_detection(self):
        with tempfile.TemporaryDirectory(prefix="k8-audit-copy-") as td:
            root = Path(td) / "repo"
            upstream = Path(td) / "upstream"
            canonical = root / "kernel/bsd.cpp"
            adapter = root / "ports/unrosetta2/bsd.cpp"
            renamed = root / "ports/renamed.cpp"
            for folder in (canonical.parent, adapter.parent, upstream):
                folder.mkdir(parents=True, exist_ok=True)
            original = ("namespace upstream_test {\n" +
                        "\n".join(f"int value_{i} = {i};" for i in range(300)) + "\n}\n")
            canonical.write_text(original)
            (upstream / "bsd.cpp").write_text(original)
            manifest = {"sources": [
                {"name": "bsd.cpp", "path": "kernel/bsd.cpp",
                 "upstream_blob_sha1": audit_g1.git_blob_sha1(canonical)}
            ]}

            def check(status):
                audit = audit_g1.Audit()
                audit_g1.check_ports_copies(audit, root, upstream, manifest)
                self.assertEqual(audit.results[-1]["check"], "sources.no_ports_copies")
                self.assertEqual(audit.results[-1]["status"], status)

            independent = "namespace cider::unrosetta2::bsd { int different() { return 23; }}"
            adapter.write_text(independent)
            check("PASS")  # Explicitly reviewed and actually different.
            renamed.write_text(original)
            check("FAIL")  # Exact source copy under another basename.
            renamed.write_text("// cosmetic rewrite\n" + original.replace(" ", "    "))
            check("FAIL")  # Whitespace/comments do not hide a source copy.
            renamed.unlink()
            adapter.write_text(original + "\n" + independent)
            check("FAIL")  # An appended namespace cannot hide an implementation copy.
            adapter.write_text(independent)
            unknown = root / "ports/unreviewed/bsd.cpp"
            unknown.parent.mkdir()
            unknown.write_text("namespace unreviewed { double k = 1.5; }")
            check("FAIL")  # A new same-name adapter requires review.


if __name__ == "__main__":
    unittest.main()
