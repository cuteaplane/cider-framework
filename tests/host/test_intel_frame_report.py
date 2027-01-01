# SPDX-License-Identifier: GPL-3.0-or-later
import importlib.util
from pathlib import Path
import tempfile
import unittest

path = Path(__file__).resolve().parents[2] / "scripts/intel-frame-report.py"
spec = importlib.util.spec_from_file_location("intel_report", path)
intel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(intel)


class IntelReportTest(unittest.TestCase):
    def test_limits_and_idle(self):
        ms = 1_000_000
        r = intel.cadence([0, 25*ms, 75*ms, 126*ms, 200*ms], 0, 200*ms)
        self.assertEqual(r["hz"], 20)
        self.assertAlmostEqual(r["over_25ms_pct"], 200/3)
        self.assertEqual(r["over_50ms"], 1)
        self.assertEqual(r["trailing_ms"], 74)
        self.assertIsNone(r["low_1pct_hz"])
        self.assertIsNone(intel.cadence([], 1, 2)["over_25ms_pct"])
        self.assertEqual(intel.cadence([i*ms for i in range(101)], 0, 102*ms)["low_1pct_hz"], 1000)

    def test_window_tail_includes_incomplete_stalls(self):
        ms = 1_000_000
        frames = [i*16*ms for i in range(101)]
        normal = intel.cadence(frames, 0, 1616*ms)
        self.assertEqual(normal["window_low_1pct_hz"], 62.5)
        stuck = intel.cadence(frames, 0, 61600*ms)
        self.assertEqual(stuck["low_1pct_hz"], 62.5)
        self.assertAlmostEqual(stuck["window_low_1pct_hz"], 1/60, places=6)
        self.assertEqual(stuck["window_max_gap_ms"], 60000)
        self.assertEqual(stuck["window_over_50ms"], 1)
        both = intel.cadence([51*ms], 0, 101*ms)
        self.assertEqual(both["window_over_50ms"], 1)
        self.assertIsNone(both["window_low_1pct_hz"])
        idle = intel.cadence([], 0, 500*ms)
        self.assertEqual(idle["window_over_50ms"], 1)
        self.assertEqual(idle["window_max_gap_ms"], 500)
        self.assertIsNone(idle["window_low_1pct_hz"])

    def test_sud_blocked_and_returned_across_snapshot(self):
        before = bytearray(704)
        after = bytearray(before)
        intel.COUNTER.pack_into(after, 0, 10, 7, 2000000, 100000000)
        intel.COUNTER.pack_into(after, 352, 0, 1, 3000, 5000000000)
        data = intel.sud_delta(before, after, 2)
        self.assertEqual(data["WindowServer"]["entries_per_s"], 5)
        self.assertEqual(data["WindowServer"]["dispatch_cpu_ms_per_s"], 1)
        self.assertEqual(data["Finder"]["calls"]["mach_msg2"]["returned"], 1)
        with self.assertRaises(ValueError):
            intel.sud_delta(after, before, 2)
        with self.assertRaises(ValueError):
            intel.sud_delta(before[:-1], after, 2)

    def test_clear_and_pending_do_not_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            session = Path(tmp)
            (session/"logs").mkdir()
            with (session/"logs/gpu-host.log").open("w") as log:
                for n, (surface, state) in enumerate(((0, "shown"), (5, "pending"), (4, "drawn")), 1):
                    print(f"frame: op=present surface={surface} swap_ns=1 wait=0:0 release=0:0 "
                          f"seq={n} state={state} result=0 ns=2,3,4,5,6,7,{8+n}", file=log)
            r = intel.report(session, 0, 100)
            self.assertEqual(r["host_completion"]["count"], 1)
            self.assertEqual(r["log"]["requests"], 3)
            self.assertNotIn("timeline", r)
            trace = intel.report(session, 0, 100, timeline=True)["timeline"]
            self.assertEqual([f["counted"] for f in trace], [False, False, True])
            self.assertEqual(trace[-1]["end_ns"], 11)

    def test_tail_pairs_preserve_signed_changes_and_missing_swaps(self):
        def frame(t, queue=3, service=2):
            return dict(swap_ns=t*10**6, start_ns=(t+queue)*10**6,
                        end_ns=(t+queue+service)*10**6)
        frames = [frame(t) for t in range(10, 1010, 10)]
        self.assertIsNone(intel.completion_tail(frames))
        frames.append(frame(1050, queue=1, service=6))
        self.assertEqual(intel.completion_tail(frames), dict(
            pairs=1, ordered_swap_pairs=1,
            matched_mean_ms=dict(completion=52, swap=50, queue_delta=-2, service_delta=4)))
        frames[-1]["swap_ns"] = 0
        self.assertEqual(intel.completion_tail(frames), dict(
            pairs=1, ordered_swap_pairs=0, matched_mean_ms=None))
        frames.append(frame(1100))
        self.assertEqual(intel.completion_tail(frames)["pairs"], 2)

    def test_completion_gaps_require_ordered_swaps(self):
        def frame(swap, end):
            return dict(swap_ns=swap*10**6, start_ns=(end-1)*10**6, end_ns=end*10**6)
        frames = [frame(10, 15), frame(35, 41), frame(70, 75), frame(69, 105),
                  frame(0, 140), frame(157, 165)]
        self.assertEqual(intel.completion_gaps(frames),
                         dict(over_25ms=4, ordered_swap_pairs=2, swap_also_over_25ms=1))
