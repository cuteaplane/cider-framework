#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise gpu-host's host scanout write tracking for the Linux direct window.

The production scanout_written() and note_scanout_written() methods are compiled with a
small fixture over the pinned wire constants. A watch's first ask and a span change draw
once; a real host write arms one redraw; an unaccounted display/BAR/span keeps the
conservative every-refresh answer, and scanout pixels stay in the host's room before
every guest block.
"""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = (ROOT / 'gpu/host/gpu-host.cpp').read_text()
CXX = os.environ.get('CXX', 'c++')


def function(source, signature):
    start = source.index(signature)
    brace = source.index('{', start)
    depth, end = 1, brace + 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[start:end]


PREAMBLE = r'''
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <mutex>

#include "reims_graphics_wire.h"

#ifndef RGFX_PCI_BAR_SCANOUTS
#define RGFX_PCI_BAR_SCANOUTS 5
#endif
#ifndef RGFX_SCANOUTS_OFFSET
#define RGFX_SCANOUTS_OFFSET 1073741824ull
#endif

struct Host {
  std::mutex scanout_lock_;
  bool scanout_watched_ = false;
  uint32_t scanout_display_ = 0;
  uint32_t scanout_bar_ = 0;
  uint64_t scanout_offset_ = 0, scanout_length_ = 0;
  uint64_t scanout_writes_ = 0, scanout_seen_writes_ = 0;
__METHODS__
'''


TESTS = r'''
};

static void check(bool ok, const char* why) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", why);
    std::abort();
  }
}

int main() {
  Host h;
  const uint64_t base = RGFX_ALLOCATIONS_OFFSET;
  const uint64_t room = RGFX_CONTEXT_ALLOCATIONS_OFFSET - RGFX_ALLOCATIONS_OFFSET;
  const uint64_t frame = 3840u * 2160u * 4u;

  // The first ask of a watch starts it and draws the initial scanout once.
  check(h.scanout_written(0, RGFX_PCI_BAR_REGION, base, frame), "first ask draws");
  check(!h.scanout_written(0, RGFX_PCI_BAR_REGION, base, frame), "no write, no redraw");
  check(!h.scanout_written(0, RGFX_PCI_BAR_REGION, base, frame), "still no write");

  // A real host write into the watched span arms exactly one redraw.
  h.note_scanout_written(0, base + 4096, 4096);
  check(h.scanout_written(0, RGFX_PCI_BAR_REGION, base, frame), "tracked write draws");
  check(!h.scanout_written(0, RGFX_PCI_BAR_REGION, base, frame), "write reported once");

  // Writes to another display or outside the watched span do not arm it.
  h.note_scanout_written(1, base, 64);
  h.note_scanout_written(0, base + frame, 64);
  h.note_scanout_written(0, base + room - 64, 64);
  check(!h.scanout_written(0, RGFX_PCI_BAR_REGION, base, frame), "unrelated writes ignored");

  // A write touching the watched span's last bytes is tracked.
  h.note_scanout_written(0, base + frame - 64, 64);
  check(h.scanout_written(0, RGFX_PCI_BAR_REGION, base, frame), "tail write draws");
  check(!h.scanout_written(0, RGFX_PCI_BAR_REGION, base, frame), "tail write reported once");

  // A scanout size/span change draws once, then stays still without writes.
  check(h.scanout_written(0, RGFX_PCI_BAR_REGION, base, 1920u * 1080u * 4u),
        "span change draws");
  check(!h.scanout_written(0, RGFX_PCI_BAR_REGION, base, 1920u * 1080u * 4u),
        "new span still without writes");

  // Showing a guest surface ends the watch; showing the scanout again starts a new
  // watch whose first ask draws it once.
  h.scanout_written(0, 0, 0, 0);
  check(h.scanout_written(0, RGFX_PCI_BAR_REGION, base, frame),
        "new watch draws scanout once");
  check(!h.scanout_written(0, RGFX_PCI_BAR_REGION, base, frame),
        "new watch then holds still");

  // Anything the host does not own keeps the conservative every-refresh redraw.
  check(h.scanout_written(1, RGFX_PCI_BAR_REGION, base, 64), "unknown display draws");
  check(h.scanout_written(1, RGFX_PCI_BAR_REGION, base, 64), "unknown display keeps drawing");
  check(h.scanout_written(0, RGFX_PCI_BAR_SCANOUTS, RGFX_SCANOUTS_OFFSET, 64),
        "scanouts BAR draws");
  check(h.scanout_written(0, RGFX_PCI_BAR_REGION, RGFX_CONTEXT_ALLOCATIONS_OFFSET, 64),
        "guest block span draws");
  check(h.scanout_written(0, RGFX_PCI_BAR_REGION, base, room + 1), "over-room span draws");

  // The callback over the C table context reaches the same state; no context draws.
  h.scanout_written(0, 0, 0, 0);
  check(Host::scanout_written_cb(&h, 0, RGFX_PCI_BAR_REGION, base, frame),
        "callback first ask draws");
  check(!Host::scanout_written_cb(&h, 0, RGFX_PCI_BAR_REGION, base, frame),
        "callback no write holds");
  check(Host::scanout_written_cb(nullptr, 0, RGFX_PCI_BAR_REGION, base, frame),
        "no context draws conservatively");
  std::printf("scanout write tracking: ok\n");
  return 0;
}
'''


def rvg_root():
    for name in ('GPU_HOST_RVG', 'DISPLAY_SIGNAL_RVG'):
        value = os.environ.get(name)
        if value and (Path(value) / 'crates/reims-vgpu-graphics/include/reims_graphics_wire.h').is_file():
            return Path(value)
    default = ROOT / 'work/src/reims-vgpu'
    if (default / 'crates/reims-vgpu-graphics/include/reims_graphics_wire.h').is_file():
        return default
    return None


def scanout_harness(source):
    methods = '\n'.join(function(source, signature) for signature in (
        '  static bool scanout_written_cb(',
        '  bool scanout_written(',
        '  void note_scanout_written('))
    return PREAMBLE.replace('__METHODS__', methods) + TESTS


@unittest.skipUnless(shutil.which(os.environ.get('CXX', 'c++')),
                     'requires a C++ compiler')
class ScanoutWrittenTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rvg = rvg_root()
        if rvg is None:
            raise unittest.SkipTest('requires pinned reims headers (set GPU_HOST_RVG or prepare work/src/reims-vgpu)')
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls.tmp.name)
        cls.binary = cls.dir / 'scanout-written'
        cpp = cls.dir / 'scanout-written.cpp'
        cpp.write_text(scanout_harness(SOURCE))
        subprocess.run([CXX, '-std=c++17', '-O1', '-g', '-pthread', '-fsanitize=address,undefined',
                        '-fno-omit-frame-pointer', '-Wall', '-Wextra', '-Werror', '-Wno-unused-result',
                        '-I', str(ROOT),
                        '-I', str(rvg / 'crates/reims-vgpu-graphics/include'),
                        str(cpp), '-o', str(cls.binary)],
                       check=True, timeout=90)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_watch_draws_once_and_tracks_real_writes(self):
        result = subprocess.run([str(self.binary)], text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_wired_and_scanout_stays_before_guest_blocks(self):
        self.assertEqual(SOURCE.count('cb.scanout_written = &Host::scanout_written_cb;'), 1)
        self.assertIn('static_assert(RGFX_CONTEXT_ALLOCATIONS_OFFSET == RGFX_ALLOCATIONS_OFFSET + RGFX_SCANOUT_SPAN,',
                      SOURCE)
        self.assertEqual(SOURCE.count('scanout.offset = '), 1)
        self.assertIn('scanout.offset = RGFX_ALLOCATIONS_OFFSET;', SOURCE)
        self.assertEqual(SOURCE.count('free_[RGFX_CONTEXT_ALLOCATIONS_OFFSET] = '), 1)
        self.assertIn('if (at < RGFX_CONTEXT_ALLOCATIONS_OFFSET) continue;', SOURCE)


if __name__ == '__main__':
    unittest.main()
