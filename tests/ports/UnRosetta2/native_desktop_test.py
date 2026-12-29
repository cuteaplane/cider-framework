# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline checks for the desktop probe. No GPU, guest or firmware required."""
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import native_desktop as probe


class Reports(unittest.TestCase):
    def test_streaming(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            logs = state / "logs"
            logs.mkdir()
            frame = b"frame: op=present surface=1 state=shown result=0 ns=1,2,3,4,5,6,"
            (logs / "gpu-host.log").write_bytes(frame + b"77\n" + frame + b"88\n")
            lines = [b"spawn setexec ok", b"[native-loop] host=2 hits=1 f3=0",
                     b"unrelated", b"[native-loop] host=2 hits=3 f3=0", b"spawn setexec ok"]
            (logs / "boot.log").write_bytes(b"\n".join(lines))
            shown, first, execs, totals, rules = probe.log_summary(state)
            self.assertEqual((shown, first, execs), (2, 77, 2))
            self.assertEqual((totals, rules), probe.loop_snapshots(lines))
            self.assertEqual(totals[2]["hits"], 3)

    def test_disposable_state(self):
        def simulate(args, mode, state, report):
            (state / "upper").mkdir()
            (state / "upper/link").symlink_to(previous)
            (state / "upper").chmod(0)
            (report / "summary.json").write_text(json.dumps({"mode": mode}))
            if mode == "fail":
                raise SystemExit(1)

        with tempfile.TemporaryDirectory() as tmp, patch.object(probe, "run_probe", simulate):
            root = Path(tmp)
            previous = root / "previous"
            previous.write_text("keep")
            args = SimpleNamespace(output=root, reports_only=True)
            probe.boot(args, "off")
            with self.assertRaises(SystemExit):
                probe.boot(args, "fail")
            reports = list(root.glob("cider-*"))
            self.assertEqual(len(reports), 2)
            for report in reports:
                self.assertEqual(list(report.iterdir()), [report / "summary.json"])
            args.reports_only = False
            probe.boot(args, "keep")
            self.assertTrue(next(root.glob("cider-keep-*/upper")).is_dir())
            self.assertEqual(previous.read_text(), "keep")


if __name__ == "__main__":
    unittest.main()
