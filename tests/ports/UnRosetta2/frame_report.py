#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline checks for the gpu-host monotonic frame report."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[3] / "scripts/unrosetta2-frame-report.py"
MS = 1_000_000
CXX = os.environ.get("CXX", "c++")


def frame(seq, state="drawn", op="present", result="0", surface=4, swap=0, offset=0,
          stamps=(10, 11, 13, 16, 30, 35, 41)):
    ns = ",".join(str(offset + ms * MS if ms else 0) for ms in stamps)
    return (f"gpu-host: frame: op={op} surface={surface} swap_ns={swap} wait=0:0 release=0:0 "
            f"seq={seq} state={state} result={result} ns={ns}")


def reply(seq, kind, seen, notify=0):
    return (f"gpu-host: frame-reply: seq={seq} kind={kind} seen_ns={seen * MS} "
            f"notify_ns={notify * MS}")


def adapter(swap_id, surface=4, offset=0):
    return (f"frame-swap: swap_id={swap_id} surface={surface} host=1 waits=2 wait_ns={4*MS} "
            f"entry_ns={offset+MS} call_ns={offset+9*MS} return_ns={offset+45*MS}")


def lane(entry, returned, engine=-1, cpu=-1, compile_ns=-1, runs=-1, pid=11, tid=22):
    return (f" lane_pid={pid} lane_tid={tid} entry_cpu_ns={entry} return_cpu_ns={returned}"
            f" engine_ns={engine} engine_cpu_ns={cpu} compile_ns={compile_ns} runs={runs}")


def invoke(lines, *args):
    return subprocess.run([sys.executable, "-B", str(SCRIPT), "-", *args], text=True,
                          input="\n".join(lines), capture_output=True, timeout=10)


class FrameReport(unittest.TestCase):
    def report(self, lines, *args):
        result = invoke(lines, "--json", *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def combined(self, lines, boot, *args):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "boot.log"
            path.write_text("\n".join(boot))
            return self.report(lines, "--boot-log", str(path), "--timeline", *args)

    def test_adapter_entry_respects_rpc_scope_and_wire_timestamp(self):
        lines = [frame(4) + " swap_id=13", reply(4, "idcp", 22, 25),
                 frame(5, offset=50*MS) + " swap_id=13"]
        boot = [adapter(13, offset=50*MS), adapter(13), adapter(13, surface=9)]
        data = self.combined(lines, boot, "--start", "0.040", "--end", "0.042")
        self.assertEqual(data["counts"]["adapter_confirmed"], 1)
        self.assertEqual(data["timeline"][0]["adapter"]["boot_line"], 2)
        self.assertEqual(data["timeline"][0]["swap_ns"], 0)
        self.assertEqual(data["confirmed_ms"]["swap_to_start"]["n"], 0)
        for name, ms in dict(entry_to_call=8, event_wait_sum=4, call_to_start=1, end_to_rpc_return=4,
                             entry_to_end=40, entry_to_rpc_return=44, entry_to_observed=29,
                             entry_to_idcp=21, entry_to_notify=24).items():
            self.assertEqual(data["adapter_ms"][name]["p50"], ms, name)
        both = self.combined(lines, boot)
        self.assertEqual(both["adapter_ms"]["entry_interval"]["p50"], 50)

    def test_swap_snapshots(self):
        lines = [frame(1) + " swap_id=7", frame(2, offset=50*MS) + " swap_id=8"]
        suffix = " raw_waits=2 raw_signals=1 copied=1"
        a = adapter(7) + " peers=0 rpc_cpu_ns=12345" + suffix
        b = (adapter(8, offset=50*MS).replace("waits=2 wait_ns=4000000", "waits=0 wait_ns=0")
             + " peers=3 rpc_cpu_ns=0 raw_waits=0 raw_signals=0 copied=1")
        report = self.combined(lines, [a, b])
        self.assertEqual(report["counts"]["rpc_copied"], 2)
        self.assertEqual(report["adapter_ms"]["rpc_thread_cpu"]["max"], 0.012345)
        self.assertEqual(report["adapter_ms"]["rpc_with_peer"]["n"], 1)
        self.assertEqual(report["adapter_ms"]["rpc_without_peer"]["n"], 1)
        self.assertEqual(report["adapter_ms"]["rpc_peer_no_events"]["mean"], 36)
        unknown = self.combined(lines, [adapter(7) + " peers=-1 rpc_cpu_ns=-1" + suffix])
        self.assertNotIn("rpc_thread_cpu", unknown["adapter_ms"])
        self.assertNotIn("rpc_without_peer", unknown["adapter_ms"])
        self.assertEqual(self.combined(lines, [a.replace("peers=0", "peers=64"), a[:-1],
                                             a.replace("raw_waits=2", "raw_waits=0")])
                         ["log"]["malformed_boot"], 3)

    def test_adjacent_pairs_follow_end_and_observed_state(self):
        lines = [frame(31) + " swap_id=4", reply(31, "idcp", 22, 23), reply(31, "complete", 51),
                 frame(32, "shown", offset=50*MS) + " swap_id=5", reply(32, "complete", 70, 71),
                 reply(32, "idcp", 112), frame(38, surface=9, offset=106*MS) + " swap_id=7",
                 reply(38, "complete", 128), reply(38, "idcp", 134, 135)]
        boot = [adapter(7, 9, 106*MS), adapter(4), adapter(5, offset=50*MS)]
        self.assertNotIn("adjacent", self.combined(lines, boot))
        report = self.combined(lines[::-1], boot, "--adjacent")
        self.assertEqual([f.get("previous_seq") for f in report["timeline"]], [None, 31, 32])
        data = report["adjacent"]
        self.assertEqual(data["counts"]["pairs"], 2)
        same, change, both = data["same_surface"], data["changed_surface"], data["all"]
        self.assertEqual((same["consecutive_seq"], change["consecutive_seq"]), (1, 0))
        self.assertEqual((same["wait_share_pct"], change["wait_share_pct"]), (25, 75))
        self.assertEqual(both["previous"]["complete"], dict(by_return=1, in_gap=1, after_entry=0, unknown=0))
        self.assertEqual(change["previous"]["idcp"]["after_entry"], 1)
        self.assertEqual(same["ms"]["post_to_idcp"], {"n": 0})
        self.assertEqual(same["ms"]["post_to_complete"]["p50"], 4)
        self.assertEqual(change["ms"]["post_to_idcp"]["p50"], 12)
        self.assertEqual(both["ms"]["return_to_entry"]["min"], 6)
        self.assertEqual(both["ms"]["return_to_entry"]["p50"], 9)
        self.assertEqual(both["total_ns"], {k: v*MS for k, v in dict(
            prev_post_to_seen=10, return_to_entry=18, entry_to_post=30, post_to_seen=16,
            post_to_idcp=12, post_to_complete=4, seen_to_rpc_return=42, entry_to_rpc_return=88).items()})

    def test_adjacent_rejections_break_the_chain(self):
        ends = [frame(1) + " swap_id=1", reply(1, "idcp", 20),
                frame(3, offset=100*MS) + " swap_id=3", reply(3, "idcp", 120)]
        boot = [adapter(1), adapter(2, offset=50*MS), adapter(3, offset=100*MS)]
        mid = frame(2, offset=50*MS) + " swap_id=2"
        for row, extra, reason in [
                (frame(2, offset=50*MS), [], "unmatched_or_unconfirmed"),
                (mid.replace("drawn", "pending"), [], "unmatched_or_unconfirmed"),
                (mid, [], "invalid_reply"),
                (mid, [reply(2, "idcp", 81)], "invalid_reply"),
                (mid, [reply(2, "idcp", 75)] * 2, "invalid_reply")]:
            with self.subTest(row=row, extra=extra):
                data = self.combined(ends + [row] + extra, boot, "--adjacent")["adjacent"]
                self.assertEqual(data["counts"][reason], 2)
                self.assertEqual(data["all"]["pairs"], 0)
                self.assertIsNone(data["all"]["wait_share_pct"])
        for seq, offset in [(2, 42), (5, 50)]:
            lines = ends + [frame(seq, offset=offset*MS) + " swap_id=2", reply(seq, "idcp", offset+20)]
            boot[1] = adapter(2, offset=offset*MS)
            data = self.combined(lines, boot, "--adjacent")["adjacent"]
            self.assertEqual(data["counts"]["unordered_or_overlapping"], 1)
            self.assertEqual(data["all"]["pairs"], 1)
            self.assertEqual(data["all"]["previous"]["complete"]["unknown"], 1)

    def test_lane_gap_totals_and_clock_skew(self):
        lines = [frame(1) + " swap_id=1", reply(1, "idcp", 20),
                 frame(2, offset=50*MS) + " swap_id=2", reply(2, "idcp", 70),
                 frame(5, surface=9, offset=105*MS) + " swap_id=3", reply(5, "idcp", 125)]
        base = 10**16
        boot = [adapter(1) + lane(base, base+MS, 0, 0, 0, 0),
                adapter(2, offset=50*MS) + lane(base+7*MS+1, base+8*MS, 4*MS, 4*MS+2, MS, 3),
                adapter(3, 9, 105*MS) + lane(base+10*MS, base+11*MS, 5*MS, 5*MS, MS, 4)]
        report = self.combined(lines[::-1], boot[::-1], "--adjacent")
        data = report["adjacent"]
        both = data["all"]["lane"]
        self.assertEqual(both["pairs"], 2)
        self.assertEqual(both["cpu"]["total_ns"], dict(return_to_entry=17*MS, thread_cpu=8*MS+1))
        self.assertEqual(both["engine"]["total_ns"], dict(
            return_to_entry=17*MS, engine=5*MS, engine_cpu=5*MS, compile=MS,
            outside_engine=12*MS, engine_no_compile=4*MS))
        self.assertEqual(both["engine"]["total_runs"], 4)
        self.assertEqual(both["engine"]["runs"]["p50"], 2)
        same, changed = data["same_surface"]["lane"], data["changed_surface"]["lane"]
        self.assertEqual(same["cpu"]["ms"]["thread_cpu"]["max"], 6.000001)
        self.assertEqual(same["engine"]["total_ns"]["engine_cpu"], 4*MS+2)
        self.assertEqual(changed["engine"]["ms"]["outside_engine"]["min"], 10)
        self.assertEqual(changed["engine"]["total_runs"], 1)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "boot.log"
            path.write_text("\n".join(boot))
            text = invoke(lines, "--boot-log", str(path), "--adjacent")
            self.assertEqual(text.returncode, 0, text.stderr)
            self.assertIn("gap_cpu pairs=2", text.stdout)
            self.assertIn("total_runs 4", text.stdout)
            self.assertIn("engine_no_compile", text.stdout)

    def test_dispatch_readiness_is_time_weighted_and_optional(self):
        # A had one peer throughout 3 ms; B spent 1 ms with three peers
        # and 2 ms with none. 2 ms with no scheduler must not dilute the ratio.
        lines, boot = [], []
        for i, (elapsed, known, shared, weighted) in enumerate(
                [(0, 0, 0, 0), (5, 3, 3, 3), (8, 6, 4, 6)], 1):
            t = 50 * (i - 1)
            lines.extend([frame(i, offset=t*MS) + f" swap_id={i}", reply(i, "idcp", t+20)])
            boot.append(adapter(i, offset=t*MS) + lane(i*2, i*2+1, elapsed*MS, 0, 0, i*3)
                        + f" known_run_ns={known*MS} with_peer_ns={shared*MS} peer_sum_ns={weighted*MS}")
        def report(rows):
            return self.combined(lines, rows, "--adjacent")["adjacent"]["all"]["lane"]
        ready = report(boot)["readiness"]
        self.assertEqual(ready["pairs"], 2)
        self.assertEqual(ready["with_peer_pct"], 66.667)
        self.assertEqual(ready["mean_ready"], 2)
        self.assertEqual(ready["total_ns"]["peer_sum"], 6*MS)
        # Damaged, pre-upgrade and reset counters cannot create false solo
        # time. Keep the valid engine timing even if readiness is unavailable.
        for row in (boot[2].split(" known_run_ns")[0], boot[2].split(" peer_sum_ns")[0],
                    boot[2] + " peer_sum_ns=0", boot[2].replace("peer_sum_ns=6000000", "peer_sum_ns=-1"),
                    boot[2].replace("known_run_ns=6000000", "known_run_ns=7000000"),
                    boot[2].replace("with_peer_ns=4000000", "with_peer_ns=2000000")):
            with self.subTest(row=row):
                data = report(boot[:2] + [row])
                self.assertEqual(data["engine"]["pairs"], 2)
                self.assertEqual(data["readiness"]["pairs"], 1)
                self.assertEqual(data["readiness"]["with_peer_pct"], 100)

    def test_lane_optional_suffix_and_independent_denominators(self):
        lines, boot = [], []
        for i, t in enumerate((0, 50, 105, 165), 1):
            lines.extend([frame(i, offset=t*MS) + f" swap_id={i}", reply(i, "idcp", t+20)])
            boot.append(adapter(i, offset=t*MS))
        legacy = self.combined(lines, boot, "--adjacent")
        self.assertNotIn("lane", legacy["adjacent"]["all"])
        suffixes = [lane(1, 2), lane(3, 0, 1, 1, 0, 1), lane(5, 6, 2, 2, 0, 2), lane(5, 8)]
        rows = [a + b for a, b in zip(boot, suffixes)]
        data = self.combined(lines, rows, "--adjacent")["adjacent"]["all"]["lane"]
        self.assertEqual(data["pairs"], 3)
        self.assertEqual(data["cpu"]["total_ns"], dict(return_to_entry=6*MS, thread_cpu=1))
        self.assertEqual(data["engine"]["total_ns"]["return_to_entry"], 11*MS)
        self.assertEqual(data["engine"]["total_runs"], 1)
        for suffix in (" lane_pi", " lane_pid=2", " lane_pid=2 lane_tid", lane(1, 2)[:-2],
                       lane(1, 2) + " runs=1", lane(1, 2, "bad"), lane(1, 2, pid=0)):
            with self.subTest(suffix=suffix):
                report = self.combined(lines, [s + suffix for s in boot], "--adjacent")
                self.assertEqual(report, legacy)

    def test_lane_breaks_and_counter_resets(self):
        lines = [frame(1) + " swap_id=1", reply(1, "idcp", 20),
                 frame(2, offset=100*MS) + " swap_id=2", reply(2, "idcp", 120)]
        a = adapter(1) + lane(1, 2, 10, 8, 4, 5)
        b = adapter(2, offset=100*MS)
        for counters in [(9, 9, 4, 6), (12, 7, 4, 6), (12, 9, 3, 6), (12, 9, 4, 4),
                         (12, 9, 7, 6), (12, 9, 4, 5), (57*MS, 9, 4, 6), (-1, -1, -1, -1)]:
            with self.subTest(counters=counters):
                boot = [a, b + lane(3, 4, *counters)]
                gap = self.combined(lines, boot, "--adjacent")["adjacent"]["all"]["lane"]
                self.assertEqual(gap["engine"]["pairs"], 0)
                self.assertEqual(gap["cpu"]["pairs"], 1)
        mid = adapter(0, offset=50*MS)
        for suffix, extra in [(lane(3, 4, pid=12), []), (lane(3, 4, tid=23), []),
                              (lane(3, 4), [mid + lane(2, 3)]), (lane(3, 4), [mid])]:
            data = self.combined(lines, [a, b + suffix] + extra, "--adjacent")["adjacent"]["all"]
            self.assertEqual(data["pairs"], 1)
            self.assertEqual(data["lane"]["pairs"], 0)

    def test_lane_never_skips_an_intervening_end(self):
        lines, boot = [], []
        for seq, tid in enumerate((22, 23, 22), 1):
            t = seq * 50
            lines.extend([frame(seq, offset=t*MS) + f" swap_id={seq}", reply(seq, "idcp", t+20)])
            boot.append(adapter(seq, offset=t*MS) + lane(t, t+1, 0, 0, 0, 0, tid=tid))
        data = self.combined(lines, boot, "--adjacent")["adjacent"]["all"]
        self.assertEqual(data["pairs"], 2)
        self.assertEqual(data["lane"]["pairs"], 0)

    def test_lane_zero_deltas_and_missing_cpu(self):
        lines = [frame(1) + " swap_id=1", reply(1, "idcp", 20),
                 frame(2, offset=44*MS) + " swap_id=2", reply(2, "idcp", 64)]
        for start, end, valid in [(2, 2, 1), (0, 3, 0), (2, 0, 0), (3, 2, 0)]:
            boot = [adapter(1) + lane(1, start, 0, 0, 0, 0),
                    adapter(2, offset=44*MS) + lane(end, 4, 0, 0, 0, 0)]
            data = self.combined(lines, boot, "--adjacent")["adjacent"]["all"]["lane"]
            self.assertEqual(data["cpu"]["pairs"], valid)
            if valid:
                self.assertEqual(data["cpu"]["total_ns"]["thread_cpu"], 0)
            self.assertEqual(data["engine"]["pairs"], 1)
            self.assertEqual(data["engine"]["total_runs"], 0)
            self.assertEqual(data["engine"]["ms"]["outside_engine"]["max"], 0)

    def test_adjacent_zero_wait_and_text(self):
        lines = [frame(1) + " swap_id=1", reply(1, "idcp", 16),
                 frame(2, offset=44*MS) + " swap_id=2", reply(2, "idcp", 60)]
        self.assertIn("--boot-log", invoke(lines, "--adjacent").stderr)
        boot = [adapter(1), adapter(2, offset=44*MS)]
        both = self.combined(lines, boot, "--adjacent")["adjacent"]["all"]
        self.assertEqual(both["ms"]["return_to_entry"]["max"], 0)
        self.assertIsNone(both["wait_share_pct"])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "boot.log"
            path.write_text("\n".join(boot))
            text = invoke(lines, "--boot-log", str(path), "--adjacent")
            self.assertEqual(text.returncode, 0, text.stderr)
            self.assertIn("same_surface pairs=1", text.stdout)
            self.assertIn("changed_surface pairs=0", text.stdout)

    def test_adapter_rejects_missing_ambiguous_or_outside_rpc(self):
        lines = [frame(1) + " swap_id=4", frame(2) + " swap_id=5", frame(3) + " swap_id=5",
                 frame(4) + " swap_id=6", frame(5), frame(6, op="swap", result="0x5") + " swap_id=7"]
        boot = [adapter(4), adapter(4), adapter(5), adapter(6, offset=3*MS), adapter(0), adapter(7),
                "frame-swap: truncated", adapter(8).replace("wait_ns=4000000", "wait_ns=99999999")]
        data = self.combined(lines, boot)
        self.assertEqual(data["log"]["malformed_boot"], 2)
        self.assertEqual(data["log"]["ambiguous_links"], 3)
        self.assertEqual(data["adapter_ms"], {})
        self.assertTrue(all("adapter" not in f for f in data["timeline"]))

    def test_input_stages_are_independent(self):
        lines = [frame(1), "frame-pointer-loss: count=4",
                 "frame-pointer: enter_ns=10000000 queued_ns=11000000 taken_ns=12000000 "
                 "done_ns=15000000 depth=2 merged=1",
                 "frame-pointer: enter_ns=15000000 queued_ns=16000000 taken_ns=18000000 "
                 "done_ns=47000000 depth=3 merged=0"]
        boot = ["frame-hid: sample_ns=12000000 enter_ns=15000000 locked_ns=16000000 "
                "done_ns=20000000 nonempty=1 queued=1",
                "frame-hid: sample_ns=0 enter_ns=21000000 locked_ns=22000000 "
                "done_ns=23000000 nonempty=-1 queued=0",
                "frame-hid: sample_ns=0 enter_ns=42000000 locked_ns=43000000 "
                "done_ns=44000000 nonempty=0 queued=1"]
        data = self.combined(lines, boot, "--end-ns", "42000000")
        self.assertEqual(data["log"]["pointer_overflow"], 4)
        self.assertEqual(data["input_counts"], dict(pointer=2, merged=1, ready_for_socket=1,
                                                      max_ring_depth=3, hid=2, queued=1,
                                                      nonempty=1, unknown_queue=1))
        self.assertEqual(data["input_ms"]["callback_to_output"]["p50"], 32)
        self.assertEqual(data["input_ms"]["drain_to_output"]["p50"], 29)
        self.assertEqual(data["input_ms"]["sample_to_hid"]["n"], 1)
        self.assertEqual(data["input_ms"]["hid_enqueue"]["p50"], 4)
        self.assertEqual(len(data["input_timeline"]), 4)
        self.assertNotIn("input", data["timeline"][0])

    def test_hid_empty_observation_follows_lock_order(self):
        def hid(enter, locked, nonempty, queued=1):
            return (f"frame-hid: sample_ns=0 enter_ns={enter*MS} locked_ns={locked*MS} "
                    f"done_ns={(locked+1)*MS} nonempty={nonempty} queued={queued}")

        # The notification and logging threads can reorder text. A failed
        # enqueue cannot start an interval. A missing queue separates runs.
        boot = [hid(1, 12, 0), hid(3, 4, 1), hid(2, 2, 0),
                hid(5, 7, 1, 0), hid(15, 15, -1, 0), hid(20, 20, 0)]
        d = self.combined([frame(1)], boot)
        wait = d["input_ms"]["hid_to_next_empty"]
        self.assertEqual((wait["n"], wait["mean"], wait["max"]), (2, 10, 11))

    def test_legacy_and_reused_surface_do_not_imply_motion(self):
        data = self.report(["gpu-host: unrelated", frame(8, "shown", offset=50*MS), frame(7)])
        self.assertEqual(data["log"]["replies"], 0)
        self.assertEqual(data["counts"]["missing_swap_ns"], 2)
        self.assertEqual(data["counts"]["missing_idcp_stamp"], 1)
        self.assertEqual(data["counts"]["missing_complete_stamp"], 1)
        self.assertEqual(data["host_completion_hz"], 20)
        self.assertEqual(data["confirmed_ms"]["completion_interval"]["n"], 1)
        self.assertEqual(data["confirmed_ms"]["post_to_observed"]["p50"], 14)
        for key in ("swap_to_start", "post_to_idcp", "notify_to_observed", "swap_to_end"):
            self.assertEqual(data["confirmed_ms"][key], {"n": 0})
        self.assertTrue(any("pixel changes" in note for note in data["notes"]))

    def test_swap_and_out_of_order_replies_join_by_sequence(self):
        first = frame(81, op="swap", result="0x5", swap=MS) + " swap_id=72"
        data = self.report([reply(81, "complete", 50), reply(82, "idcp", 70), first,
                            frame(82, offset=50*MS), reply(81, "idcp", 22, 25)],
                           "--start", "0.041", "--end-ns", str(91*MS), "--timeline")
        self.assertEqual(data["log"]["requests"], 2)
        self.assertEqual(data["counts"]["requests"], 1)
        self.assertEqual(data["timeline"][0]["swap_id"], 72)
        self.assertEqual(data["host_completion_hz"], 20)
        for key, ms in dict(swap_to_start=9, start_to_ready=1, ready_to_lock=2, lock_to_post=3,
                            post_to_idcp=6, idcp_to_notify=3, notify_to_observed=5,
                            observed_to_return=5, notify_to_return=10, return_to_end=6,
                            host_request=31, swap_to_idcp=21, swap_to_end=40).items():
            self.assertEqual(data["confirmed_ms"][key]["p50"], ms, key)
        self.assertEqual(data["async_ms"]["idcp_notify_to_complete"]["p50"], 25)
        self.assertEqual(data["async_ms"]["idcp_to_complete"]["p50"], 28)

    def test_held_source_and_late_idcp(self):
        data = self.report([frame(1, "shown", "swap", "0x3"), reply(1, "complete", 20, 22),
                            reply(1, "idcp", 57), frame(2, op="swap", result="0x4", offset=100*MS)])
        self.assertEqual(data["counts"]["confirmed"], 2)
        self.assertEqual(data["confirmed_ms"]["post_to_idcp"]["n"], 0)
        self.assertEqual(data["confirmed_ms"]["complete_to_notify"]["p50"], 2)
        self.assertEqual(data["confirmed_ms"]["notify_to_observed"]["p50"], 8)
        self.assertEqual(data["async_ms"]["complete_to_idcp"]["p50"], 37)

    def test_waits_clears_refusals_and_timeouts(self):
        data = self.report([frame(0, "none", "swap", "0x1", stamps=(10, 11, 0, 0, 0, 0, 41)),
                            frame(9, "none", surface=0, stamps=(10, 11, 13, 16, 0, 35, 41)),
                            frame(10, "pending"), reply(10, "idcp", 65),
                            frame(11, "refused", result="0xe00002c7"), reply(11, "refused", 22, 23),
                            frame(12, "pending", "swap", "0x3")])
        self.assertEqual(data["counts"]["clear"], 1)
        self.assertEqual(data["counts"]["timeout"], 2)
        self.assertEqual(data["counts"]["unconfirmed"], 4)
        self.assertEqual(data["counts"]["confirmed"], 0)
        self.assertIsNone(data["host_completion_hz"])
        self.assertEqual(data["confirmed_ms"]["host_request"]["n"], 0)
        self.assertEqual(data["wait_by_state_ms"]["pending"]["n"], 2)
        self.assertEqual(data["wait_by_state_ms"]["refused"]["p50"], 14)
        self.assertEqual(data["outcomes"]["swap/none/0x1"], 1)

    def test_malformed_and_ambiguous_records(self):
        data = self.report([frame(3), frame(3), reply(3, "idcp", 20, 22),
                            frame(4), reply(4, "idcp", 21, 24), reply(4, "idcp", 22, 25),
                            "frame: op=swap", frame(6, stamps=(10, 9, 13, 16, 30, 35, 41)),
                            frame(7, stamps=(10, 11, 13)), reply(17, "idcp", 20, 17),
                            reply(18, "complete", 30), frame(8, swap=99*MS)])
        self.assertEqual(data["log"]["first_malformed_lines"], [7, 8, 9, 10])
        self.assertEqual(data["log"]["unmatched_reply_sequences"], 1)
        self.assertEqual(data["log"]["reused_sequences"], 1)
        self.assertEqual(data["log"]["duplicate_reply_kinds"], 1)
        self.assertEqual(data["counts"]["swap_after_start"], 1)
        self.assertEqual(data["confirmed_ms"]["post_to_idcp"]["n"], 0)

    def test_wake_races_do_not_create_negative_durations(self):
        data = self.report([frame(1), reply(1, "idcp", 25, 31),
                            frame(2), reply(2, "idcp", 28), frame(3), reply(3, "idcp", 35)])
        self.assertEqual(data["counts"]["notify_after_observed"], 1)
        self.assertEqual(data["counts"]["missing_notify"], 1)
        self.assertEqual(data["counts"]["reply_outside_wait"], 1)
        self.assertEqual(data["confirmed_ms"]["notify_to_observed"]["n"], 0)
        self.assertEqual(data["confirmed_ms"]["post_to_idcp"]["n"], 2)

    def test_drag_window_preserves_integer_ns(self):
        base = 10**16
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "drag.txt"
            path.write_text("edge 9999999.99 100 1800\ndown 10000000.041000001\nup 10000000.041000002\n")
            data = self.report([frame(1, offset=base), frame(2, offset=base+1), frame(3, offset=base+2)],
                               "--drag", str(path), "--timeline")
            self.assertEqual([row["seq"] for row in data["timeline"]], [2])
            self.assertEqual(data["start_ns"], base + 41*MS + 1)
            self.assertEqual(invoke([], "--drag", str(path), "--start", "0").returncode, 2)
            path.write_text("down 7\n")
            self.assertEqual(invoke([], "--drag", str(path)).returncode, 2)

    def test_window_edge_lags_submissions_and_keeps_motion_after_release(self):
        # Upward movement. Two host completions occur before any sampled
        # movement, and half of the distance is only seen after button up.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "drag.txt"
            trace = ("edge 0 180 200\ndown 0.01\nedge 0.1 180 200\n"
                     "edge 0.2 130 200\nedge 0.4 130 200\nup 0.41\n"
                     "edge 0.5 130 200\nedge 0.6 80 200\nedge 0.7 80 200\n")
            path.write_text(trace)
            lines = [frame(1), frame(2, offset=40*MS)]
            args = ("--drag", str(path), "--edge-travel", "100")
            motion, = self.report(lines, *args)["edge_motion"]
            self.assertEqual(motion["first_from_down_ms"], [90, 190])
            self.assertEqual(motion["last_from_up_ms"], [90, 190])
            self.assertEqual(motion["changes_per_drag_s"], 5)
            self.assertEqual(motion["tracking_lag_ms"]["max"], 199)
            self.assertEqual(motion["change_interval_ms"]["max"], 400)
            self.assertIsNone(self.report(lines, *args)["edge_summary"]["change_1pct_low_hz"])
            # An occluded edge or truncated recording must not report fast motion.
            for bad in (trace.replace("0.4 130", "0.4 160"), trace.split("edge 0.7")[0]):
                path.write_text(bad)
                self.assertEqual(invoke(lines, *args).returncode, 2)

    def test_empty_queue_uses_the_following_edge_sample(self):
        def hid(ms, nonempty=0, queued=1):
            return (f"frame-hid: sample_ns=0 queued={queued} nonempty={nonempty} "
                    f"enter_ns={ms*MS} locked_ns={ms*MS} done_ns={(ms+1)*MS}")

        with tempfile.TemporaryDirectory() as tmp:
            args = ["--edge-travel", "100"]
            for i in range(2):
                p = Path(tmp) / str(i)
                p.write_text(f"down {i}.01\nup {i}.41\nedge {i}.00 180 200\n"
                             f"edge {i}.20 130 200\nedge {i}.30 130 200\n"
                             f"edge {i}.42 80 200\nedge {i}.50 80 200\n")
                args.extend(["--drag", str(p)])
            # Reversed log order. At 150 ms the commanded displacement
            # was 35 px. After the empty observation the edge has moved
            # 50 px, so the difference is negative, not a 140 ms stall.
            boot = [hid(180), hid(150), hid(205, -1), hid(220, queued=0),
                    hid(240), hid(270), hid(310), hid(1150)]
            d = self.combined([frame(1)], boot, *args)["edge_summary"]["lag_after_empty_ms"]
            # Ignore unknown or failed enqueues, captures after release
            # and pairs straddling the idle gap between the two drags.
            self.assertEqual((d["n"], d["min"], d["max"]), (2, -60, 30))

    def test_edge_tail_ignores_repeats_and_the_pause_between_gestures(self):
        # Two 51-step drags give 100 intervals. Repeated captures during a
        # stall are not motion, and the idle gap must not dominate the tail.
        with tempfile.TemporaryDirectory() as tmp:
            args = ["--edge-travel", "51"]
            for i in range(2):
                path = Path(tmp) / str(i)
                lines = [f"edge {10*i} 1 100", f"down {10*i}.001"]
                for k in range(1, 57):
                    if k == 52:
                        lines.append(f"up {10*i}.515")
                    position = 1 + k if k < 51 else (51 if k < 55 else 52)
                    lines.append(f"edge {10*i}.{10*k:03d} {position} 100")
                path.write_text("\n".join(lines))
                args.extend(["--drag", str(path)])
            data = self.report([frame(1)], *args)["edge_summary"]
            self.assertEqual(data["change_interval_ms"]["n"], 100)
            self.assertEqual(data["change_interval_ms"]["p50"], 10)
            self.assertEqual(data["change_interval_ms"]["p99"], 50)
            self.assertEqual(data["change_1pct_low_hz"], 20)

    def test_completion_tail_includes_stalls_beyond_p99(self):
        # 101 intervals, slowest two span 100 + 300 ms. A reciprocal
        # percentile would miss the 300 ms stall.
        offsets = [50*i for i in range(100)] + [5050, 5350]
        lines = [frame(i, offset=t*MS) for i, t in enumerate(offsets, 1)]
        data = json.loads(invoke(lines, "--json").stdout)
        self.assertEqual(data["confirmed_ms"]["completion_interval"]["p95"], 50)
        self.assertEqual(data["host_completion_1pct_low_hz"], 5)

    def test_disjoint_drags_skip_gaps_and_keep_late_replies(self):
        with tempfile.TemporaryDirectory() as tmp:
            first, second = Path(tmp) / "a", Path(tmp) / "b"
            first.write_text("down 0.041\nup 0.141\n")
            second.write_text("down 1.041\nup 1.141\n")
            args = ("--drag", str(second), "--drag", str(first))
            offsets = [0, 50, 100, 1000, 1050]
            lines = [frame(i, offset=t*MS) + f" swap_id={i}" for i, t in enumerate(offsets, 1)]
            lines.append(reply(2, "complete", 350))
            boot = [adapter(i, offset=t*MS) + lane(t+1, t+2) for i, t in enumerate(offsets, 1)]
            for t in offsets:
                ns = (t + 41)*MS
                boot.append(f"frame-hid: sample_ns=0 queued=1 nonempty=0 enter_ns={ns} locked_ns={ns} done_ns={ns}")
            d = self.combined(lines, boot, *args)
            self.assertEqual(d["active_ns"], 200*MS)
            self.assertEqual(d["host_completion_hz"], 20)
            self.assertIsNone(d["host_completion_1pct_low_hz"])
            self.assertEqual(d["counts"]["confirmed"], 4)
            self.assertEqual(d["input_counts"]["hid"], 4)
            empty = d["input_ms"]["hid_to_next_empty"]
            self.assertEqual((empty["n"], empty["max"]), (2, 50))
            self.assertEqual([r["drag_index"] for r in d["timeline"]], [0, 0, 1, 1])
            self.assertEqual(d["timeline"][1]["replies"]["complete"]["seen_ns"], 350*MS)
            for table, name in [("confirmed_ms", "start"), ("confirmed_ms", "completion"),
                                ("adapter_ms", "entry"), ("input_ms", "hid")]:
                stats = d[table][name + "_interval"]
                self.assertEqual((stats["n"], stats["max"]), (2, 50))
            replies = [reply(i, "idcp", t+20) for i, t in enumerate(offsets, 1)]
            report = self.combined(lines + replies, boot, *args, "--adjacent")
            self.assertEqual([f.get("previous_seq") for f in report["timeline"]], [None, 1, None, 4])
            adj = report["adjacent"]
            self.assertEqual(adj["counts"]["candidates"], 2)
            self.assertEqual(adj["all"]["lane"]["cpu"]["pairs"], 2)
            self.assertEqual(adj["all"]["ms"]["return_to_entry"]["max"], 6)
            self.assertEqual(adj["all"]["previous"]["complete"]["unknown"], 2)
            second.write_text("down 0.140\nup 0.200\n")
            self.assertIn("overlap", invoke(lines, *args).stderr)
            second.write_text("down 0.141\nup 0.200\n")
            self.assertEqual(self.report(lines, *args)["counts"]["confirmed"], 3)

    def test_empty_window_and_errors(self):
        data = self.report([frame(1)], "--start-ns", "1", "--end", "0.001")
        self.assertEqual(data["counts"]["requests"], 0)
        self.assertIsNone(data["host_completion_hz"])
        self.assertEqual(invoke([], "--end", "3", "--start", "4").returncode, 2)
        self.assertEqual(invoke([], "--end", "1.0000000001").returncode, 2)
        self.assertIn("--trace-frames", invoke(["no ledger"]).stderr)
        self.assertIn("unavailable", invoke([frame(1)]).stdout)

    @unittest.skipUnless(shutil.which(CXX), "requires a C++17 compiler")
    def test_production_trace_format_and_notify_reset(self):
        source = r"""
// SPDX-License-Identifier: GPL-3.0-or-later
#include "gpu/host/frame_trace.hpp"
#include <cstdarg>
#include <cstdio>
static uint64_t now() {
  static uint64_t tick = 0;
  return tick += 1000000;
}
static void say(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vprintf(fmt, ap);
  va_end(ap);
  puts("");
}
int main() {
  FrameTrace frame(say, now, "swap", 7, now(), 11, 12, 13, 14);
  frame.swap_id = 42;
  frame.mark(FrameTrace::Ready);
  PresentStage stage(&frame);
  stage.locked();
  const auto seq = stage.posted(UINT64_MAX);
  FrameReplyTrace reply(say, now);
  reply.seen();
  reply.notifying();
  reply.finish(seq, "idcp");
  frame.mark(FrameTrace::Notified);
  frame.state = "drawn";
  frame.mark(FrameTrace::Returned);
  frame.finish(5);
  reply.seen();
  reply.finish(seq, "complete");
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "frame-writer"
            subprocess.run([CXX, "-std=c++17", "-I", str(SCRIPT.parents[1]), "-x", "c++",
                            "-", "-o", str(binary)], text=True, input=source, check=True, timeout=30)
            lines = subprocess.check_output([binary], text=True, timeout=5).splitlines()
        data = self.report(lines, "--timeline")
        row = data["timeline"][0]
        self.assertEqual(row["seq"], 2**64 - 1)
        self.assertEqual(row["swap_id"], 42)
        self.assertEqual(row["wait"], [11, 12])
        self.assertEqual(row["release"], [13, 14])
        self.assertEqual(row["replies"]["complete"]["notify_ns"], 0)
        self.assertEqual(data["confirmed_ms"]["notify_to_observed"]["p50"], 1)
        self.assertEqual(data["async_ms"]["idcp_notify_to_complete"]["p50"], 4)


if __name__ == "__main__":
    unittest.main()
