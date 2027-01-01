#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline regression tests for the high-speed motion report."""

import runpy
import unittest
from pathlib import Path


report = Path(__file__).resolve().parents[3] / "scripts/unrosetta2-motion-report.py"
module = runpy.run_path(str(report))
summarize = module["summarize"]
swipe_series = module["swipe_series"]


class MotionTest(unittest.TestCase):
    def setUp(self):
        self.trace = dict(mode="drag", begin=10., end=10.4, distance=-300,
                          hz=60, leg=.2, reverse=True,
                          events=[[10., 0], [10.2, -300], [10.4, 0]],
                          samples=[[10.1, 0], [10.21, -60], [10.31, -60],
                                   [10.46, -100], [10.6, 0], [11., 0]])

    def test_reversed(self):
        r = summarize(self.trace)
        self.assertEqual(r["max_sampled_error_pt"], 240)
        self.assertEqual(r["turn_shortfall_pt"], 200)
        self.assertEqual(r["changes_during_input"], 1)
        self.assertEqual(r["max_stationary_ms"], 210)
        self.assertEqual(r["last_change_after_release_ms"], 200)
        self.assertEqual(r["quiet_tail_ms"], 400)

    def test_scroll_uses_change_count(self):
        self.trace.update(mode="scroll", samples=[[10.05, 100], [10.2, 101],
                                                  [10.31, 101], [10.5, 100], [11., 0]])
        r = summarize(self.trace)
        self.assertEqual(r["changes_during_input"], 2)
        self.assertEqual(r["last_change_after_release_ms"], 0)
        self.assertNotIn("max_sampled_error_pt", r)

    def test_swipe_intervals(self):
        rows = [[(.001, 900), (.1, 351), (.2, 1000), (.21, 351), (.24, 351)],
                [(.1, 350), (.15, 401), (.18, 402), (.3, 0)],
                [(.05, 600), (.2, 0)], [(.2, 0)]]
        result = swipe_series(rows)
        self.assertEqual(result["changes_200ms"], 5)
        self.assertEqual(result["swipes_with_two_changes_200ms"], 2)
        self.assertEqual(result["changes"][0], dict(observed=3, median_ms=100))
        self.assertEqual(result["changes"][3], dict(observed=1, median_ms=240))
        self.assertEqual(result["first_gap"], dict(observed=2, median_ms=65))
        self.assertIsNone(swipe_series(rows[2:])["first_gap"]["median_ms"])
        for invalid in ([], [[]], [[(.1, 490)]], [[(.3, 900), (.2, 401)]],
                        [[(.2, float("nan"))]], [[(.2, -1)]]):
            with self.assertRaises(ValueError):
                swipe_series(invalid)
        with self.assertRaises(ValueError):
            swipe_series(rows, -1)

    def test_sampling_gaps_include_unchanged_frames(self):
        result = swipe_series([[(-.01, 500), (.025, 501), (.1, 0), (.15, 90), (.25, 600)],
                               [(.23, 700)]])
        self.assertEqual(result["swipes_with_two_changes_200ms"], 0)
        self.assertEqual(result["gestures"][0]["max_sample_gap_200ms"], 75)
        self.assertEqual(result["gestures"][1]["max_sample_gap_200ms"], 200)
        self.assertEqual(result["max_sample_gap_200ms"]["median_ms"], 137.5)

    def test_missing_or_invalid(self):
        for samples in ([], [[10.1, 0], [10.2, 0]], [[10.2, 1], [11., 20]],
                        [[10.2, None], [11., 0]], [[10.2, 0], [11., 0]],
                        [[10.2, -100], [10.1, 0], [11., 0]]):
            with self.assertRaises((ValueError, TypeError)):
                summarize(dict(self.trace, samples=samples))


if __name__ == "__main__":
    unittest.main()
