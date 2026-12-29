#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline P7 candidate screening regressions. No guest or firmware."""
from collections import Counter
import gzip
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "ports/arch/arm64/native_bridge"))
import candidates as screen


class Cache:
    """A few symbolized blocks, including both the resolver and Base leaf."""
    uuid = screen.UUID
    images = {1: screen.PLATFORM, 2: screen.MATH, 3: "vImage"}
    symbols = {0x100: (2, "_powf"), 0x200: (3, None), 0x300: (1, "__platform_strcmp")}
    for name, pc in screen.STARTS.items():
        suffix = "$VARIANT$Base" if name in ("strcmp", "strncmp") else ""
        symbols[pc] = (1, "__platform_" + name + suffix)

    def image(self, pc):
        return next((i for start, (i, _) in self.symbols.items() if start <= pc < start + 0x80), None)

    def describe(self, pc):
        start = max(a for a in self.symbols if a <= pc)
        image, symbol = self.symbols[start]
        return self.images[image], start, symbol

    def read(self, pc, size):
        return bytes(size)


LOG = b"""unrelated output
ur2p1 sample 1 Finder 10 4099 jit 185552b40 30
ur2p1 sample 1 Finder 11 4099 jit 185552b70 0
ur2p1 sample 1 Finder 12 4099 jit 185553190 0
ur2p1 sample 1 Finder 13 4099 compile 185552b70 0
ur2p1 sample 1 Finder 14 4099 bridge 0 0
ur2p1 lost 1 Finder 15 7
ur2p1 sample 2 Finder 16 4099 jit 1855570f8 90
ur2p1 sample 2 Finder 17 4099 jit 300 8
ur2p1 sample 2 Finder 18 4099 jit 100 0
ur2p1 sample 2 Finder 19 4099 jit 200 0
ur2p1 sample 2 Finder 20 4099 jit 999 0
"""
ID = f"ur2p1 cache 1 Finder 9 {screen.UUID}\n".encode()
COUNTS = b"""ur2c1 begin 2 Dock 1 top128
ur2c1 block 2 Dock 2 185552b70 0 10 185552b70 0 8 185552b80 0 2 0
ur2c1 total 2 Dock 2 period 1 1 10 8 2 0 0 0 0 0 0 0
"""


class Candidates(unittest.TestCase):
    def test_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profile.gz"
            path.write_bytes(gzip.compress(ID + LOG))
            result = screen.report(path, Cache(), False)
        self.assertEqual(result["identity"], "recorded")
        a, b = result["processes"]
        self.assertEqual((a["samples"], a["jit"], a["lost"]), (5, 3, 7))
        self.assertEqual(a["string_roles"], {"entry": 1, "next": 1})
        self.assertEqual(a["functions"]["memcmp"]["roles"], {"next": 1})
        self.assertEqual(b["string_roles"], {"align": 1})
        self.assertEqual(b["other_strings"]["samples"], 1)
        self.assertEqual(b["math"]["functions"], {"libsystem_m.dylib/_powf": 1})
        self.assertEqual(b["vector"]["functions"], {"vImage/0x200": 1})
        self.assertEqual(result["totals"]["strings"], 3)
        self.assertEqual(result["totals"]["samples"], 10)

    def test_identity(self):
        self.assertEqual(screen.samples(LOG.splitlines(), True)[-1], "assumed")
        wrong = ID.replace(b"C208", b"C209")
        for data, assume in [(LOG, False), (ID + LOG + wrong, True),
                             (ID + LOG + b"ur2p1 sample bad", False), (ID, False)]:
            with self.assertRaises(ValueError):
                screen.samples(data.splitlines(), assume)

    def test_page_and_function_identity(self):
        cache = Cache()
        with self.assertRaisesRegex(ValueError, "platform page"):
            screen.verify(cache)
        pages = {pc: hashlib.sha256(bytes(16384)).hexdigest() for pc in screen.PAGES}
        with patch.dict(screen.PAGES, pages):
            screen.verify(cache)
            with patch.dict(cache.symbols, {screen.STARTS["strcmp"]: (1, "__platform_strcmp")}):
                with self.assertRaisesRegex(ValueError, "function start"):
                    screen.verify(cache)
        cache.uuid = ""
        with self.assertRaisesRegex(ValueError, "26B131"):
            screen.verify(cache)

    def test_roles(self):
        for fn, roles in screen.ROLES.items():
            offsets = Counter(x for group in roles.values() for x in group)
            self.assertNotIn(0, offsets)
            self.assertEqual(max(offsets.values()), 1)
            self.assertEqual(screen.role(fn, 0), "entry")
            self.assertEqual(screen.role(fn, 1), "other")
        for fn, offset, expected in [
                ("strlen", 0x34, "first"), ("strlen", 0x30, "next"),
                ("strnlen", 0x50, "check"), ("strcmp", 0x90, "mixed"),
                ("strcmp", 0x40, "mixed"), ("strncmp", 0xb0, "mixed"),
                ("strncmp", 0x5c, "next"), ("memchr", 0x40, "next"),
                ("memchr", 0x48, "first"), ("memcmp", 0x100, "short")]:
            self.assertEqual(screen.role(fn, offset), expected)

    def test_counters(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "counts"
            path.write_bytes(COUNTS)
            row, = screen.counter_report(path, True)["processes"]
            self.assertEqual(row["back_edges"], {"strlen+0x30->+0x30": 8})
            self.assertEqual(row["entries"], 10)
            path.write_bytes(COUNTS.split(b"ur2c1 total")[0])
            with self.assertRaisesRegex(ValueError, "incomplete"):
                screen.counter_report(path, True)

    def test_counter_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "counts.gz"
            path.write_bytes(gzip.compress(COUNTS))
            with self.assertRaisesRegex(ValueError, "missing counter UUID"):
                screen.counter_report(path, False)
            path.write_bytes(gzip.compress(ID + COUNTS))
            self.assertEqual(screen.counter_report(path, False)["identity"], "recorded")
            path.write_bytes(gzip.compress(COUNTS + ID.replace(b"C208", b"C209")))
            with self.assertRaisesRegex(ValueError, "mismatch"):
                screen.counter_report(path, True)


if __name__ == "__main__":
    unittest.main()
