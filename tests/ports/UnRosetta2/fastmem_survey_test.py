#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests of the P11 report protocol. No firmware or execution engine."""

from pathlib import Path
import subprocess
import unittest


REPORT = Path(__file__).with_name("fastmem_report.awk")

# Synthetic reads. The PCs share a direct mapping. Its best window is
# smaller than the entire interval, and the second quantum replaces it.
LOG = """p11start 9 32 dependent ranges
p11q 9 8 0 18 3 3 3 3 0 16ffc0000 170000000 6 6 1ed844000 3
p11map 9 8 0 7 4 6 1ed800000 1edc00000 7 r-- rw- direct cache
p11map 9 8 0 4 3 4 1ee000000 1ee200000 8 rw- rw- direct cache
p11map 9 8 0 3 2 3 16ffc0000 170000000 6 rw- rwx anon sp
p11map 9 8 0 1 0 1 180400000 180800000 5 r-x r-x direct cache
p11map 9 8 0 1 0 1 100000000 100004000 9 r-- r-- external-shared other
p11map 9 8 0 1 0 0 0 0 0 --- --- tagged none
p11map 9 8 0 1 0 0 0 0 0 --- --- split none
p11pc 9 8 188000820 9 0 0 0 0 0 0 0 0 5 1ed844000 0
p11map 9 8 188000820 5 4 5 1ed800000 1edc00000 7 r-- rw- direct cache
p11map 9 8 188000820 4 3 4 1ee000000 1ee200000 8 rw- rw- direct cache
p11pc 9 8 184752818 9 3 3 3 3 0 16ffc0000 170000000 6 3 16fffc000 3
p11map 9 8 184752818 2 0 1 1ed800000 1edc00000 7 r-- rw- direct cache
p11map 9 8 184752818 3 2 3 16ffc0000 170000000 6 rw- rwx anon sp
p11map 9 8 184752818 1 0 1 180400000 180800000 5 r-x r-x direct cache
p11map 9 8 184752818 1 0 1 100000000 100004000 9 r-- r-- external-shared other
p11map 9 8 184752818 1 0 0 0 0 0 --- --- tagged none
p11map 9 8 184752818 1 0 0 0 0 0 --- --- split none
p11q 9 10 0 8 0 0 0 0 0 0 0 0 6 1ed844000 0
p11map 9 10 0 6 5 6 1ed800000 1edc00000 10 rw- rw- direct cache
p11map 9 10 0 2 1 2 1edc00000 1ede00000 10 r-- rw- direct cache
p11pc 9 10 188000820 8 0 0 0 0 0 0 0 0 6 1ed844000 0
p11map 9 10 188000820 6 5 6 1ed800000 1edc00000 10 rw- rw- direct cache
p11map 9 10 188000820 2 1 2 1edc00000 1ede00000 10 r-- rw- direct cache
p11q 9 42 0 0 0 0 0 0 0 0 0 0 0 0 0
"""
LEGACY = "\n".join(line for line in LOG.replace(" ranges", "").splitlines()
                   if not line.startswith("p11map")) + "\n"


class SurveyReport(unittest.TestCase):
    def report(self, log=LOG, option=None, status=0):
        args = ["awk"]
        if option:
            args.extend(["-v", option])
        result = subprocess.run([*args, "-f", REPORT], input=log, text=True, capture_output=True)
        self.assertEqual(result.returncode, status, result.stderr)
        return sorted(result.stdout.splitlines())

    def test_legacy(self):
        self.assertEqual(self.report(LEGACY), self.report())
        self.assertIn("total 3 26 12 3 3 3 3 0 3", self.report())
        self.report(LEGACY, "ranges=summary", status=2)

    def test_summary(self):
        self.assertEqual(self.report(option="ranges=summary"), [
            "0x184752818 1 9 2 3 1 3 2 2 1 3 3",
            "0x188000820 2 17 7 10 0 0 13 7 7 11 11",
            "total 3 26 9 13 1 3 15 9 8 13 12",
        ])

    def test_interval_identity(self):
        rows = self.report(option="ranges=detail")
        self.assertIn("0x188000820 1 5 4 5 1ed800000 1edc00000 7 r-- rw- direct cache", rows)
        self.assertIn("0x188000820 1 6 5 6 1ed800000 1edc00000 10 rw- rw- direct cache", rows)
        self.assertIn("total 1 1 0 0 0 0 0 --- --- split none", rows)
        self.assertIn("total 1 1 0 0 0 0 0 --- --- tagged none", rows)
        # Same permissions at the same VA, but a different allocation.
        replaced = LOG.replace("10 rw- rw- direct", "10 r-- rw- direct")
        rows = self.report(replaced, "ranges=detail")
        self.assertIn("0x188000820 1 6 5 6 1ed800000 1edc00000 10 r-- rw- direct cache", rows)
        self.assertIn("0x188000820 1 2 1 2 1edc00000 1ede00000 10 r-- rw- direct cache", rows)

    def test_shared_and_alias(self):
        for kind in ("shared", "alias", "external-alias", "other-id"):
            rows = self.report(LOG.replace("external-shared", kind), "ranges=summary")
            self.assertIn("total 3 26 9 13 1 3 15 9 8 13 12", rows)

    def test_fixed_bounds(self):
        rows = self.report(LEGACY, "base=1ed844000")
        self.assertIn("total 3 26 12 12", rows)
        self.assertIn("0x184752818 1 9 0 3", rows)
        self.assertIn("total 3 26 3 8", self.report(LEGACY, "base=16fffc000"))
        self.report(LEGACY, "base=1ed844008", status=2)
        self.report(LEGACY.replace("6 1ed844000", "4 180444000", 1), "base=1ed844000", status=2)

    def test_corruption(self):
        for bad in [
            LOG.replace(" 7 r-- rw-", " 70 r-- rw-", 1),
            LOG.replace(" 3 2 3 16ffc", " 3 2 2 16ffc", 1),
            LOG.replace(" 1 0 0 0 0 0 --- --- split", " 1 0 1 0 0 0 --- --- split", 1),
            LOG.replace("p11map 9 8 0", "p11map 9 8 1", 1),
            LOG.replace(" 7 4 6 ", " 7 7 6 ", 1),
            LOG[:LOG.rindex("p11map")],
        ]:
            self.report(bad, "ranges=summary", status=2)
        self.report(LOG + "p11drop 9 54 capacity\n", "ranges=detail", status=1)


if __name__ == "__main__":
    unittest.main()
