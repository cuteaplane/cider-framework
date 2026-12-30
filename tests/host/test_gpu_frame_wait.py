#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""CPU-only regression for the GPU host control ring and its offline report."""

import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
REPORT = runpy.run_path(str(Path(__file__).with_name("gpu_frame_wait.py")))["report"]
SEQ = (1 << 63) + 7
FRAME = ("frame: op=present surface=4 swap_ns=0 wait=0:0 release=0:0 "
         f"seq={SEQ} state=drawn result=0 ns=10,11,12,15,60,70,80 swap_id=7")
REPLY = f"frame-reply: seq={SEQ} kind=idcp seen_ns=50 notify_ns=52"
RING = f"frame-ring: seq={SEQ} kind=idcp irq_ns=30 service_ns=35 read_ns=40 dispatch_ns=45"
BOOT = "frame-swap: swap_id=7 surface=4 host=1 waits=0 wait_ns=0 entry_ns=1 call_ns=9 return_ns=101"
DEVICE = [f"14 1 r0take 6 {SEQ} {4 << 32}", f"17 2 r0job 6 {SEQ}", f"19 2 r0jobdone {SEQ}",
          f"29 3 r0post {0x49444350} {SEQ} 1", f"90 4 r0post 256 {SEQ} 1"]
SHOW = f"18 5 pshow {SEQ}"
READY = f"22 6 pready 1229210448 {SEQ}"


class FrameWaitTest(unittest.TestCase):
    def test_rpc_partition_without_device_trace(self):
        data = REPORT([FRAME, REPLY], [BOOT], timeline=True)
        d = data["timeline"][0]["intervals_ns"]
        self.assertEqual(d["rpc_edges"], 22)
        self.assertEqual(d["rpc_edges"], d["call_to_start"] + d["end_to_rpc_return"])
        self.assertEqual(d["rpc_outside_wait"], sum(d[k] for k in (
            "rpc_edges", "start_to_locked", "locked_to_post", "observed_to_end")))
        self.assertEqual(d["entry_to_rpc_return"],
                         d["entry_to_call"] + d["rpc_outside_wait"] + d["post_to_observed"])
        self.assertNotIn("adjacent_lane_ms", data)

    def test_adjacent_lane_surface_and_dependency_evidence(self):
        lane = (" lane_pid=1 lane_tid=2 entry_cpu_ns=1 return_cpu_ns=8"
                " engine_ns=0 engine_cpu_ns=0 compile_ns=0 runs=0")
        first = BOOT + lane
        second = BOOT.replace("swap_id=7", "swap_id=8").replace(
            "entry_ns=1 call_ns=9 return_ns=101", "entry_ns=110 call_ns=119 return_ns=205")
        second += lane.replace("entry_cpu_ns=1 return_cpu_ns=8", "entry_cpu_ns=14 return_cpu_ns=18")
        later = FRAME.replace(str(SEQ), str(SEQ+1)).replace("swap_id=7", "swap_id=8").replace(
            "10,11,12,15,60,70,80", "120,121,122,125,170,180,190")
        reply = f"frame-reply: seq={SEQ+1} kind=idcp seen_ns=165 notify_ns=168"
        host = [FRAME, REPLY, later, reply]
        device = [f"126 1 r0take 6 {SEQ+1} {4 << 32}", f"127 2 r0job 6 {SEQ+1}",
                  f"128 2 pqueue {SEQ+1} 0 0 0 0", f"129 2 r0jobdone {SEQ+1}",
                  f"130 2 pcheck {SEQ+1} 1 0 0 0", f"131 2 pshow {SEQ+1}",
                  f"132 2 pready 1229210448 {SEQ+1}", f"133 2 r0post 1229210448 {SEQ+1} 1"]
        same = REPORT(host, [second, first], device)["adjacent_lane_ms"]["same_surface"]
        self.assertEqual(same["return_to_entry"]["total_ns"], 9)
        self.assertEqual(same["gap_thread_cpu"]["total_ns"], 6)
        # The surface ID survives backing block replacement. Never infer
        # registration reuse from the ID or a repeated writer sequence.
        source = (f"frame-source: seq={SEQ} serial=1 cpu_gen=0 registrations=2 "
                  "writer_queue=7 writer_seq=8 registered_ns=9")
        later_source = source.replace(str(SEQ), str(SEQ + 1))
        for record, name in [(later_source, "unchanged_counters_gap"),
                             (later_source.replace("serial=1", "serial=2"), "reallocated_gap"),
                             (later_source.replace("cpu_gen=0", "cpu_gen=1"), "changed_counters_gap"),
                             (later_source.replace("registrations=2", "registrations=3"),
                              "changed_counters_gap")]:
            data = REPORT([record, *host, source], [second, first])
            self.assertEqual(data["counts"]["matched_source"], 2)
            self.assertEqual(data["adjacent_lane_ms"]["same_surface"][name]["total_ns"], 9)
        key = "empty_queue_no_dependencies_rpc"
        self.assertEqual(same[key]["total_ns"], 86)
        device[2] = f"128 2 pqueue {SEQ+1} 0 1 0 0"
        # A writer can already be ready at the first check.
        self.assertNotIn(key, REPORT(host, [first, second], device)["adjacent_lane_ms"]["same_surface"])
        other = [FRAME, REPLY, later.replace("surface=4", "surface=5"), reply]
        changed = REPORT(other, [first, second.replace("surface=4", "surface=5")])
        self.assertNotIn(key, changed["adjacent_lane_ms"]["changed_surface"])
        interrupted = first.replace("entry_ns=1 call_ns=9 return_ns=101",
                                    "entry_ns=102 call_ns=103 return_ns=104")
        for boot, windows, extra in [
                ([first, second], [(80, 81), (190, 191)], []),
                ([first, second.replace("lane_tid=2", "lane_tid=3")], (), []),
                ([first, interrupted, second], (), []),
                ([first, second], (), [FRAME.replace(str(SEQ), "9").replace(",80 ", ",105 ")])]:
            self.assertNotIn("adjacent_lane_ms", REPORT(host + extra, boot, windows=windows))

    def test_ambiguous_source_does_not_hide_a_valid_reply(self):
        source = (f"frame-source: seq={SEQ} serial=1 cpu_gen=0 registrations=2 "
                  "writer_queue=7 writer_seq=8 registered_ns=9")
        for lines, reason in [([source, source], "duplicate_source"),
                              ([source.replace("serial=1", "serial=0")], "malformed_source"),
                              ([source.replace("registered_ns=9", "registered_ns=16")],
                               "registration_after_post")]:
            data = REPORT([FRAME, REPLY, *lines], timeline=True)
            self.assertEqual(data["counts"][reason], 1)
            self.assertNotIn("source", data["timeline"][0])

    def test_present_checks_partition_the_wait_and_keep_writer_identity(self):
        device = DEVICE + [f"18 2 pqueue {SEQ} 1 2 1 1",
                           f"20 3 pcheck {SEQ} 1 1 0 0",
                           f"22 4 pcheck {SEQ} 2 2 0 0",
                           f"24 5 pcheck {SEQ} 3 3 {SEQ} 17",
                           f"25 6 pcheck {SEQ} 4 3 2 9",
                           f"27 6 pcheck {SEQ} 5 0 0 0",
                           f"28 6 pshow {SEQ}", f"29 6 pready 1229210448 {SEQ}"]
        keys = ("before_queue", "queue_to_check", "check_fill", "check_signal", "check_writer", "check_ready")
        for post, expected in [(15, [0, 1, 2, 2, 3, 1]), (23, [0, 0, 0, 1, 3, 1]),
                               (28, [0, 0, 0, 0, 0, 0])]:
            with self.subTest(post=post):
                frame = FRAME.replace(",15,", f",{post},")
                data = REPORT([frame, REPLY], [BOOT], reversed(device), timeline=True)
                self.assertEqual(data["counts"]["checks_matched"], 1)
                row, = data["timeline"]
                d = row["intervals_ns"]
                self.assertEqual([d[k] for k in keys], expected)
                self.assertEqual(sum(expected), d["job_done_to_show"])
                self.assertEqual(row["readiness"]["ahead"], 1)
                self.assertEqual(row["readiness"]["changes"][2]["queue"], SEQ)
                self.assertEqual(row["readiness"]["changes"][3]["writer"], 9)
                self.assertEqual(data["entry_shares"]["all"]["check_writer"]["total_ns"], 3 if post < 28 else 0)

    def test_ready_at_first_check_or_before_job_return(self):
        for queued, show, before in [(17, 18, 0), (20, 21, 1)]:
            device = DEVICE + [f"{queued} 2 pqueue {SEQ} 0 0 0 0",
                               f"{show} 2 pcheck {SEQ} 1 0 0 0", f"{show} 2 pshow {SEQ}", READY]
            row, = REPORT([FRAME, REPLY], device=device, timeline=True)["timeline"]
            self.assertEqual(row["intervals_ns"]["before_queue"], before)
            self.assertEqual(row["intervals_ns"]["check_writer"], 0)

    def test_early_complete_retains_observations_without_inventing_wait_samples(self):
        host = [FRAME.replace("drawn", "shown"), REPLY.replace("idcp", "complete")]
        device = DEVICE[:2] + [f"18 2 pqueue {SEQ} 0 0 0 0", f"19 2 pcheck {SEQ} 1 0 0 0",
                               f"20 2 pshow {SEQ}", f"21 2 pready 256 {SEQ}",
                               f"22 2 r0post 256 {SEQ} 0", f"23 2 r0jobdone {SEQ}"]
        data = REPORT(host, device=reversed(device), timeline=True)
        row, = data["timeline"]
        self.assertEqual(row["readiness"]["changes"], [{"at_ns": 19, "state": "ready"}])
        self.assertEqual(data["counts"]["checks_before_job_done"], 1)
        self.assertNotIn("checks_matched", data["counts"])
        self.assertNotIn("job_done_to_show", row["intervals_ns"])
        self.assertNotIn("check_ready", data["wait_ms"]["complete"])
        for i, bad in [(3, f"19 2 pcheck {SEQ} 2 0 0 0"), (5, READY),
                       (6, f"51 2 r0post 256 {SEQ} 0"), (7, f"23 4 r0jobdone {SEQ}")]:
            invalid = device.copy()
            invalid[i] = bad
            self.assertNotIn("readiness", REPORT(host, device=invalid, timeline=True)["timeline"][0])

    def test_reject_partial_or_impossible_check_chains(self):
        start = f"17 2 pqueue {SEQ} 0 1 0 0"
        first = f"18 2 pcheck {SEQ} 1 3 7 8"
        last = f"21 2 pcheck {SEQ} 2 0 0 0"
        for bad in [[start], [first, last], [start, last], [start, first],
                    [start, first, last, first], [start, first, last, start],
                    [start, first, last, f"22 2 pcheck {SEQ} 3"],
                    [start, f"18 2 pcheck {SEQ} 1 1 0 0", last],
                    [start, f"18 2 pcheck {SEQ} 1 0 0 0", last],
                    [start, f"22 2 pcheck {SEQ} 1 3 1 2", last],
                    [start, first, f"19 3 pcheck {SEQ} 2 3 7 9", f"21 3 pcheck {SEQ} 3 0 0 0"],
                    [start, first, f"19 3 pcheck {SEQ} 2 3 7 8", f"21 3 pcheck {SEQ} 3 0 0 0"]]:
            device = DEVICE + bad + [f"22 5 pshow {SEQ}", READY]
            data = REPORT([FRAME, REPLY], device=device, timeline=True)
            row, = data["timeline"]
            self.assertEqual(row["intervals_ns"]["job_done_to_show"], 3)
            self.assertNotIn("check_writer", row["intervals_ns"])
            self.assertNotIn("readiness", row)
            self.assertNotIn("checks_matched", data["counts"])

    def test_reordered_full_path_and_post_race(self):
        data = REPORT([RING, FRAME, REPLY], [BOOT], reversed(DEVICE), [(80, 81)], True)
        row, = data["timeline"]
        self.assertEqual(row["seq"], SEQ)
        self.assertEqual(data["counts"]["take_before_post_stamp"], 1)
        d = row["intervals_ns"]
        self.assertEqual([d[k] for k in ("post_to_take", "take_to_job", "job",
                                         "job_done_to_answer", "answer_to_seen")], [0, 2, 2, 10, 21])
        self.assertEqual(sum(d[k] for k in ("post_to_irq", "irq_to_service", "service_to_read",
                                             "read_to_dispatch", "dispatch_to_seen", "seen_to_observed")), 45)
        self.assertEqual(data["entry_shares"]["all"]["job_done_to_answer"]["percent"], 10)
        self.assertEqual(data["wait_ms"]["idcp"]["dispatch_to_seen"]["p50"], 0.000005)
        self.assertNotIn("job_to_show", d)
        self.assertNotIn("incomplete_show_ready", data["counts"])
        self.assertFalse(REPORT([FRAME, REPLY], windows=[(1, 80)])["wait_ms"])

    def test_show_ready_partitions_only_the_observed_job_tail(self):
        for show, ready, post, expected in [
                (17, 18, 15, [0, 0, 10]), (18, 24, 15, [0, 5, 5]),
                (21, 26, 15, [2, 5, 3]), (29, 29, 15, [10, 0, 0]),
                (21, 26, 23, [0, 3, 3])]:
            with self.subTest(show=show, ready=ready, post=post):
                frame = FRAME.replace(",15,", f",{post},")
                device = DEVICE + [f"{show} 5 pshow {SEQ}", f"{ready} 6 pready 1229210448 {SEQ}",
                                   f"28 6 pready 256 {SEQ}", f"26 6 pready 7 {SEQ}",
                                   "25 5 pshow 9", "27 6 pready 1229210448 9"]
                data = REPORT([frame, REPLY], [BOOT], reversed(device), timeline=True)
                row, = data["timeline"]
                self.assertEqual(data["counts"]["show_ready_matched"], 1)
                self.assertEqual(row["stamps_ns"]["show_ns"], show)
                self.assertEqual(row["stamps_ns"]["ready_ns"], ready)
                d = row["intervals_ns"]
                self.assertEqual([d[k] for k in ("job_done_to_show", "show_to_ready", "ready_to_answer")],
                                 expected)
                self.assertEqual(sum(expected), d["job_done_to_answer"])
                self.assertEqual(d["job_to_show"], show - 17)
                self.assertEqual(d["show_to_ready_full"], ready - show)
                self.assertEqual(d["ready_to_answer_full"], 29 - ready)
                self.assertEqual(data["entry_shares"]["all"]["show_to_ready"]["total_ns"], expected[1])

    def test_bad_show_ready_keeps_original_device_split(self):
        for extra in ([SHOW], [READY], [SHOW, SHOW, READY], [SHOW, READY, READY],
                      [SHOW, f"24 3 pready 256 {SEQ}"], [SHOW, f"24 3 pready 42 {SEQ}"],
                      [SHOW, "24 3 pready 1229210448 9"], [f"16 5 pshow {SEQ}", READY],
                      [f"23 5 pshow {SEQ}", READY], [SHOW, f"30 6 pready 1229210448 {SEQ}"],
                      [SHOW, f"21 0 pready 1229210448 {SEQ}"], [SHOW, "21 6 pready 256"],
                      [f"18 5 pshow {SEQ} 1", READY], [SHOW, f"21 6 pready 0x49444350 {SEQ}"]):
            with self.subTest(extra=extra):
                data = REPORT([FRAME, REPLY], device=DEVICE + extra, timeline=True)
                self.assertEqual(data["counts"]["device_matched"], 1)
                self.assertEqual(data["timeline"][0]["intervals_ns"]["job_done_to_answer"], 10)
                self.assertNotIn("show_ns", data["timeline"][0]["stamps_ns"])
                self.assertNotIn("job_to_show", data["wait_ms"]["idcp"])
                self.assertNotIn("show_to_ready", data["wait_ms"]["idcp"])

    def test_complete_wins_without_covering_irq(self):
        host = [FRAME.replace("drawn", "shown"), REPLY.replace("idcp", "complete"),
                RING.replace("idcp", "complete").replace("30", "0").replace("35", "0"),
                REPLY.replace("50 notify_ns=52", "90 notify_ns=0"), RING]
        device = DEVICE[:-1] + [f"25 4 r0post 256 {SEQ} 0", SHOW, READY, f"24 4 pready 256 {SEQ}"]
        data = REPORT(host, device=device, timeline=True)
        row, = data["timeline"]
        self.assertEqual(row["kind"], "complete")
        self.assertEqual(row["intervals_ns"]["job_done_to_answer"], 6)
        self.assertEqual(row["intervals_ns"]["ready_to_answer"], 1)
        self.assertEqual(data["wait_ms"]["complete"]["show_to_ready"]["p50"], 0.000005)
        self.assertNotIn("post_to_irq", row["intervals_ns"])
        self.assertEqual(data["counts"]["no_covering_irq"], 1)

    def test_no_guessed_links(self):
        for extra in (FRAME, REPLY):
            data = REPORT([FRAME, REPLY, extra, RING], device=DEVICE)
            self.assertEqual(data["wait_ms"], {})
        data = REPORT([FRAME, REPLY, RING, RING, "frame-ring: truncated"], [BOOT, BOOT], DEVICE * 2)
        self.assertEqual(data["counts"]["duplicate_ring"], 1)
        self.assertEqual(data["counts"]["malformed_ring"], 1)
        self.assertEqual(data["counts"]["incomplete_device"], 1)
        self.assertNotIn("entry_shares", data)
        self.assertNotIn("post_to_read", data["wait_ms"]["idcp"])
        self.assertNotIn("job", data["wait_ms"]["idcp"])
        self.assertEqual(REPORT([FRAME.replace("drawn", "pending"), REPLY, RING])["wait_ms"], {})

    def test_reject_wrong_surface_worker_or_clock(self):
        for index, old, new in [(0, str(4 << 32), str(5 << 32)), (2, "19 2", "19 3"),
                                (3, "29 ", "18 "), (3, "29 ", "51 ")]:
            device = DEVICE.copy()
            device[index] = device[index].replace(old, new)
            data = REPORT([FRAME, REPLY, RING.replace("45", "55")], device=device)
            self.assertNotIn("answer_to_seen", data["wait_ms"]["idcp"])
            self.assertEqual(data["counts"]["invalid_ring_order"], 1)

    def test_tail_and_stage_denominators_use_paired_frames(self):
        # Same IOSurface, two calls. Only the faster one has a ring record.
        later = FRAME.replace(str(SEQ), "9").replace("swap_id=7", "swap_id=8")
        later = later.replace("10,11,12,15,60,70,80", "120,121,122,125,170,180,190")
        boot = BOOT.replace("swap_id=7", "swap_id=8").replace(
            "entry_ns=1 call_ns=9 return_ns=101", "entry_ns=110 call_ns=119 return_ns=310")
        reply = "frame-reply: seq=9 kind=idcp seen_ns=165 notify_ns=168"
        data = REPORT([FRAME, REPLY, RING, later, reply], [boot, BOOT])
        shares = data["entry_shares"]
        self.assertEqual(shares["all"]["post_to_seen"]["percent"], 25)
        self.assertEqual(shares["all"]["post_to_irq"]["percent"], 15)
        self.assertEqual(shares["slowest_tenth"]["post_to_seen"]["percent"], 20)
        self.assertNotIn("post_to_irq", shares["slowest_tenth"])


# Run one iteration of the actual service loop against a memory ring. Leave
# device startup, placement, queue scans and the desktop out of this fixture.
DRIVER = r"""
#include <cassert>
int main() {
  for (bool enabled : {false, true}) {
    g_trace_frames = enabled;
    Host h;
    Host::raise(&h, RGFX_CONTROL_VECTOR);  // even before the region exists
    std::vector<uint64_t> region(RGFX_DEVICE_INFO_OFFSET / 8);
    h.region_ = reinterpret_cast<uint8_t*>(region.data());
    auto* ring = const_cast<uint8_t*>(h.ring0_complete());
    constexpr uint64_t size = RGFX_CONTROL_RING_DATA_SIZE;
    h.consumed_ = size - 8;
    store64(ring + kProducer, h.consumed_);
    h.service_loop();  // no work, establishes the callback's watch
    assert(ticks == 0);
    auto* data = ring + RGFX_RING_HEADER_SIZE;
    uint32_t pad[] = {RGFX_MSG_PAD, 8};
    memcpy(data + h.consumed_, pad, sizeof pad);
    const uint64_t seq = (uint64_t{1} << 63) + 7;
    RgfxMsgHeader copy{Host::kPresentCopied, sizeof copy, seq};
    memcpy(data, &copy, sizeof copy);
    store64(ring + kProducer, size + sizeof copy);
    Host::raise(&h, RGFX_CONTROL_VECTOR);
    RgfxComplete done{};
    done.header = {RGFX_EVT_COMPLETE, sizeof done, 9};
    done.status = RGFX_STATUS_OK;
    memcpy(data + sizeof copy, &done, sizeof done);
    store64(ring + kProducer, size + sizeof copy + sizeof done);
    Host::raise(&h, RGFX_CONTROL_VECTOR);
    h.copies_[seq] = h.copies_[9] = Host::CopyState::kPending;
    h.presents_[9] = Host::Presented{4, 7};
    h.service_loop();
    assert(h.copies_[seq] == Host::CopyState::kDrawn && h.copies_[9] == Host::CopyState::kShown);
    assert(load64(ring + kConsumer) == load64(ring + kProducer));
    assert(enabled ? ticks > 0 : ticks == 0);
  }
}
"""


class RingServiceTest(unittest.TestCase):
    def test_production_dispatch_and_disabled_clocks(self):
        rvg = Path(os.environ.get("GPU_HOST_RVG", ROOT / "work/src/reims-vgpu"))
        includes = [ROOT / "gpu/host", ROOT / "kernel", rvg / "guest/kext/src",
                    rvg / "crates/reims-vgpu-c/include", rvg / "crates/reims-vgpu-graphics/include"]
        cxx = os.environ.get("CXX", "c++")
        if not shutil.which(cxx) or not all(p.is_dir() for p in includes):
            self.skipTest("requires a C++17 compiler and local reims-vgpu headers")
        src = (ROOT / "gpu/host/gpu-host.cpp").read_text()
        src = src[:src.index("}  // namespace", src.index("class Host {"))] + "}\n"
        src = src.replace(" private:", " public:", 1)
        start = src.index("static uint64_t record_now_ns()")
        clock = "static uint64_t ticks; static uint64_t record_now_ns() { return ++ticks; }"
        src = src[:start] + clock + src[src.index("\n}", start) + 2:]
        start = src.index("  void service_loop() {")
        src = (src[:start] + "  void service_loop() {\n" + src[src.index("    const uint64_t data =", start):])
        src = src.replace("      take_display_ring();", "      return;", 1)
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "ring"
            subprocess.run([cxx, "-std=c++17", "-pthread", "-O1", "-ffunction-sections",
                            "-Wl,--gc-sections", *["-I" + str(p) for p in includes],
                            "-x", "c++", "-", "-o", str(binary)], check=True, input=src + DRIVER,
                           text=True, timeout=60)
            run = subprocess.run([binary], capture_output=True, text=True, check=True, timeout=5)
            lines = run.stderr.splitlines()
        self.assertEqual(len(lines), 4)
        self.assertIn(f"frame-ring: seq={SEQ} kind=idcp irq_ns=1 service_ns=2 read_ns=3 dispatch_ns=4", lines[1])
        self.assertIn("frame-ring: seq=9 kind=complete irq_ns=0 service_ns=0 read_ns=3 dispatch_ns=7", lines[3])


if __name__ == "__main__":
    unittest.main()
