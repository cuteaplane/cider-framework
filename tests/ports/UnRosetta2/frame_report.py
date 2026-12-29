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

    def test_disjoint_drags_skip_gaps_and_keep_late_replies(self):
        with tempfile.TemporaryDirectory() as tmp:
            first, second = Path(tmp) / "a", Path(tmp) / "b"
            first.write_text("down 0.041\nup 0.141\n")
            second.write_text("down 1.041\nup 1.141\n")
            args = ("--drag", str(second), "--drag", str(first))
            offsets = [0, 50, 100, 1000, 1050]
            lines = [frame(i, offset=t*MS) + f" swap_id={i}" for i, t in enumerate(offsets, 1)]
            lines.append(reply(2, "complete", 350))
            boot = [adapter(i, offset=t*MS) for i, t in enumerate(offsets, 1)]
            for t in offsets:
                ns = (t + 41)*MS
                boot.append(f"frame-hid: sample_ns=0 queued=1 nonempty=0 enter_ns={ns} locked_ns={ns} done_ns={ns}")
            d = self.combined(lines, boot, *args)
            self.assertEqual(d["active_ns"], 200*MS)
            self.assertEqual(d["host_completion_hz"], 20)
            self.assertEqual(d["counts"]["confirmed"], 4)
            self.assertEqual(d["input_counts"]["hid"], 4)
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
