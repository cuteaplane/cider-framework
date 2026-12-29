#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Standalone CLI regression for the offline P5 report. No guest or firmware."""

import gzip
import json
from pathlib import Path
from struct import pack_into
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[3] / "scripts/unrosetta2-profile.py"


def make_cache(directory):
    """Two tiny images in a UUID-linked subcache with shared __LINKEDIT."""
    path = directory / "dyld_shared_cache_arm64e"
    main, part = bytearray(4096), bytearray(12288)
    for data, address, uuid in [(main, 0x1000, b"a" * 16), (part, 0x2000, b"b" * 16)]:
        pack_into("<16sII", data, 0, b"dyld_v1  arm64e", 0x200, 1)
        pack_into("<16s", data, 0x58, uuid)
        pack_into("<QQQII", data, 0x200, address, len(data), 0, 5, 5)
    pack_into("<II", main, 0x188, 0x280, 1)
    pack_into("<16s8x32s", main, 0x280, b"b" * 16, b".01")
    pack_into("<II", main, 0x1c0, 0x300, 2)
    images = [(b"libobjcMsgSend1.dylib", b"_objc_msgSend", b"_objc_release_x0"),
              (b"libsystem_platform.dylib", b"__platform_strlen", b"__platform_strcmp$VARIANT$Base")]
    for i, (name, first, second) in enumerate(images):
        # Keep room for the subcache header and mapping in the first page.
        addr = 0x2400 + i * 0x1000
        pos = 0x400 + i * 64
        pack_into("<Q16xI4x", main, 0x300 + i * 32, addr, pos)
        pack_into("<64s", main, pos, b"/usr/lib/" + name)
        start = addr - 0x2000
        pack_into("<I12xII", part, start, 0xfeedfacf, 4, 152 + 72 + 16 + 24)
        cmd = start + 32
        pack_into("<II16sQQ32x", part, cmd, 0x19, 152, b"__TEXT", addr, 0x400)
        pack_into("<I", part, cmd + 64, 1)
        pack_into("<16s16sQQ", part, cmd + 72, b"__text", b"__TEXT", addr + 0x200, 0x80)
        cmd += 152
        pack_into("<II16sQQQQ", part, cmd, 0x19, 72, b"__LINKEDIT", 0x4000, 4096, 0x2000, 4096)
        link = 0x2000 + i * 256
        pack_into("<IIII", part, cmd + 72, 0x26, 16, link, 5)
        pack_into("<IIIIII", part, cmd + 88, 2, 24, link + 16, 2, link + 64, 128)
        # ULEB128 starts at +0x200, +0x220 and +0x240 (stripped).
        pack_into("<5B", part, link, 0x80, 4, 32, 32, 0)
        pack_into("<IB3xQ", part, link + 16, 1, 15, addr + 0x200)
        pack_into("<IB3xQ", part, link + 32, 2 + len(first), 15, addr + 0x220)
        pack_into("<128s", part, link + 64, b"\0" + first + b"\0" + second + b"\0")
    path.write_bytes(main)
    path.with_suffix(".01").write_bytes(part)
    return path


LOG = b"""stderr noise \xff
ur2p1 block 12 Finder 101 2604 0 a000 16 100
ur2p1 block 13 Dock 102 2604 0 a000 10 200
ur2p1 block 12 Finder 103 2604 1 a100 8 300
ur2p1 reset 12 NewName 104
ur2p1 block 12 Finder 105 2604 0 b000 32 400
ur2p1 block 12 Finder 106 3600 0 b008 8 500
ur2p1 fork 14 Finder 107 12
ur2p1 sample 14 Finder 108 8195 jit 2604 1c
"""


class Report(unittest.TestCase):
    def invoke(self, *args, data=b"", log="-", success=True):
        proc = subprocess.run([sys.executable, "-B", SCRIPT, log, *args],
                              input=data, capture_output=True, timeout=15)
        self.assertEqual(proc.returncode, 0 if success else 2, proc.stderr)
        self.assertNotIn(b"Traceback", proc.stderr)
        return proc.stdout

    def report(self, *args, **kwargs):
        return json.loads(self.invoke("--json", *args, **kwargs))

    def test_mixed_input_and_missing_coverage(self):
        data = b"""private-noise \xff
ur2p1 future private-noise
ur2p1 sample 1 Finder 200 9 jit ff 10
ur2p1 sample 1 Finder 203 8 bridge 0 0
ur2p1 sample 1 Finder 201 9 compile 0 0
ur2p1 sample 1 Finder 202 8 engine 0 0
ur2p1 sample 1 Finder 204 0 outside 0 0
ur2p1 sample 1 Finder 205 9 jit f0 0
ur2p1 sample 2 Finder 201 8 jit 80 0
ur2p1 lost 1 Finder 200 7
ur2p1 lost 1 Finder 204 2
ur2p1 lost 1 Finder 205 5
ur2p1 error 1 Finder timer-unavailable
ur2p1 error 2 Finder signal-unavailable
ur2p1 lost 1 Finder 200 -1
ur2p1 sample 1 Finder 210 4 jit 0x123 0
ur2p1 sample 1 Finder 210 4 bridge 0 1
ur2p1 block 1 private-noise
ur2p1 block 1 Finder 210 100 0 fffffffffffffff0 32 50
"""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "stderr.gz"
            path.write_bytes(gzip.compress(data))
            result = self.report("--start-us", "200", "--end-us", "205", "--pid", "1", log=path)
        self.assertNotIn("private-noise", str(result))
        self.assertEqual(result["input"]["malformed"], 5)
        self.assertEqual(result["input"]["dropped"], 14)
        self.assertEqual(result["summary"]["dropped"], 9)
        self.assertEqual(result["summary"]["setup_errors"], 1)
        self.assertEqual(result["setup_errors"][0]["reason"], "timer-unavailable")
        proc, = result["processes"]
        self.assertEqual(proc["samples"], 5)
        self.assertEqual(proc["kinds"], dict(jit=1, engine=1, bridge=1, compile=1, outside=1))
        self.assertEqual({t["guest_thread"]: t["samples"] for t in proc["threads"]}, {8: 2, 9: 2, 0: 1})
        self.assertEqual(proc["pcs"][0]["guest_pc"], "0xff")
        self.assertIsNone(proc["pcs"][0]["module"])
        self.assertEqual(proc["compile_ns"], 0)
        self.assertIn(b"signal-unavailable", self.invoke(data=data))

    def test_thread_filter_keeps_process_counters(self):
        data = LOG + b"""ur2p1 sample 12 Finder 102 4 outside 0 0
ur2p1 sample 12 Finder 103 4099 jit 2604 2
ur2p1 lost 12 Finder 104 3
ur2p1 sample 12 /private-noise 105 4099 jit 2604 2
"""
        r = self.report("--thread", "0x1003", "--pid", "12", data=data)
        self.assertEqual(r["summary"]["samples"], 1)
        self.assertEqual(r["summary"]["dropped"], 3)
        self.assertEqual(r["summary"]["blocks"], 4)
        self.assertEqual(r["summary"]["compile_ns"], 1300)
        self.assertEqual(r["input"]["malformed"], 1)
        self.assertNotIn("private-noise", str(r))

    def test_compilation(self):
        r = self.report(data=LOG)
        self.assertEqual(r["summary"]["samples"], 1)
        stats = r["compilation"]["unverified"]
        self.assertEqual((stats["blocks"], stats["keys"], stats["cross_keys"]), (5, 3, 1))
        self.assertEqual((stats["cross_blocks"], stats["within_blocks"]), (1, 1))
        self.assertEqual((stats["compile_ns"], stats["cross_compile_ns"]), (1500, 200))
        self.assertEqual(stats["cross_compile_pct"], 13.333)
        self.assertEqual((stats["hot_bytes"], stats["cross_hot_bytes"]), (74, 10))
        cross, = r["compilation"]["top_cross"]
        self.assertEqual((cross["guest_pc"], cross["fpcr"], cross["pids"]), ("0x2604", "0x0", 2))
        self.assertEqual(r["processes"][0]["fork_parents"], {"12": 1})
        self.assertEqual(r["processes"][0]["pcs"][0]["guest_pc"], "0x2604")
        filtered = self.report("--name", "Finder", "--start-us", "103", "--end-us", "106", data=LOG)
        self.assertEqual(filtered["compilation"]["unverified"]["blocks"], 2)
        self.assertEqual(filtered["compilation"]["top_cross"], [])

    def test_snapshots(self):
        def mappings(*args):
            return self.report(*args, data=LOG)["mappings"]

        hit, = mappings("--host-pc", "a00f", "--at-us", "101")
        self.assertEqual((hit["host_end"], hit["offset"], hit["guest_pc"]), ("0xa010", "0xf", "0x2604"))
        self.assertFalse(mappings("--host-pc", "a010"))
        self.assertEqual(len(mappings("--guest-pc", "0x2604", "--at-us", "103")), 3)
        self.assertFalse(mappings("--guest-pc", "2604", "--pid", "12", "--name", "Finder", "--at-us", "104"))
        self.assertEqual(len(mappings("--guest-pc", "2604", "--at-us", "105")), 2)
        self.assertEqual([m["pid"] for m in mappings("--guest-pc", "2604")], [13])
        self.assertEqual(mappings("--host-pc", "b008")[0]["guest_pc"], "0x3600")
        self.assertFalse(mappings("--host-pc", "b008", "--pid", "14"))

    def test_symbols_and_candidates(self):
        pcs = [0x2604, 0x260c, 0x2624, 0x2640, 0x3600, 0x3624, 0x3680, 0xffff]
        samples = "".join(f"ur2p1 sample 12 Finder 101 1 jit {pc:x} 2a\n" for pc in pcs)
        data = LOG + samples.encode() + b"ur2p1 sample 12 Finder 102 2 bridge 3600 0\n"
        with tempfile.TemporaryDirectory() as tmp:
            main = make_cache(Path(tmp))
            result = self.report("--dsc", tmp, data=data)
            proc = result["processes"][0]
            self.assertEqual(proc["coverage"], dict(dsc_executable=7, dsc_unattributed=1,
                                                    module=6, function=6, symbol=5))
            self.assertEqual(proc["functions"][0]["symbol"], "_objc_msgSend")
            self.assertEqual(proc["functions"][0]["samples"], 2)
            hints = proc["focus"]
            self.assertEqual(hints["objc"]["samples"], 4)
            self.assertEqual(hints["objc_msgSend"]["samples"], 2)
            self.assertEqual(hints["objc_arc"]["samples"], 1)
            self.assertEqual(hints["native_candidate"], dict(samples=2, pct_all=22.222, pct_jit=25))
            self.assertEqual(hints["candidate.strcmp"]["samples"], 1)
            self.assertEqual(result["compilation"]["dsc"]["cross_blocks"], 1)
            self.assertEqual(result["compilation"]["top_cross"][0]["image_offset"], "0x204")
            self.assertIsNone(self.report("--dsc", main, "--guest-pc", "2644")["query"]["symbol"])
            part = main.with_suffix(".01")
            part.write_bytes(part.read_bytes().replace(b"b" * 16, b"c" * 16))
            self.invoke("--dsc", main, success=False)

    def test_cache_identity(self):
        cache_id = b"61616161-6161-6161-6161-616161616161"
        first = b"ur2p1 cache 12 Finder 100 " + cache_id + b"\n"
        other = first.replace(b"61", b"62")
        self.assertEqual(self.report(data=first)["dsc_uuid"], cache_id.decode())
        self.invoke(data=first + other, success=False)
        with tempfile.TemporaryDirectory() as tmp:
            path = make_cache(Path(tmp))
            self.invoke("--dsc", path, data=first)
            self.invoke("--dsc", path, data=other, success=False)

    def test_empty_and_options(self):
        self.assertEqual(self.report()["processes"], [])
        self.invoke("--at-us", "12", success=False)
        self.invoke("--host-pc", "20", "--end-us", "5", success=False)
        self.invoke("--start-us", "200", "--end-us", "200", success=False)


if __name__ == "__main__":
    unittest.main()
