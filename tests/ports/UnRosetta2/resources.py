#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Test recorded resource selection and replay on a synthetic firmware tree."""
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[3] / 'scripts/unrosetta2-resources.py'
api = runpy.run_path(str(SCRIPT))
RUNNER = Path(sys.argv.pop(1)).resolve() if len(sys.argv) > 1 and not sys.argv[1].startswith('-') else None


def row(name, size=3):
    return f'resource-v1 {size} System/Example.app/Resources/{name}\n'.encode()


class Resources(unittest.TestCase):
    @unittest.skipUnless(RUNNER, 'requires a guest runner')
    def test_capture(self):
        import file_mmap as vm
        app = vm.guest.Arm64()
        vm.open_path(app)
        vm.success(app, 'failed', None)
        app.mov_reg(19, 0)
        for length in (vm.PAGE, vm.PAGE * 2):
            vm.mmap(app, size=length)
            vm.success(app, 'failed', None)
        vm.guest.emit_exit(app, 0)
        app.label('failed')
        vm.guest.emit_exit(app, 1)
        app.label('path')
        name = 'System/Example.app/Resources/Test Table'
        app.raw(b'/' + name.encode() + b'\0')
        images = vm.build_images(app.assemble())
        images[name] = images.pop('data.bin')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel, data in images.items():
                path = root / rel
                path.parent.mkdir(exist_ok=True, parents=True)
                path.write_bytes(data)
            for enabled in ('0', '1'):
                env = dict(os.environ, CIDER_ARM64_RECORD_RESOURCES=enabled,
                           CIDER_ARM64E_OVERLAY=str(root))
                result = subprocess.run([RUNNER, '--root', root, '--', '/bin/app'], env=env,
                                        capture_output=True, check=True, timeout=10)
                self.assertEqual(result.stderr.count(b'resource-v1 '), int(enabled))
                entries = list(api['entries'](result.stderr))
                if enabled == '1':
                    self.assertEqual(entries, [(name.encode().split(b'/'), len(vm.DATA))])
                    self.assertEqual(api['warm'](root, result.stderr), (1, len(vm.DATA), 0))
                else:
                    self.assertEqual(entries, [])

    def test_order_and_bounds(self):
        invalid = (b'other log\nresource-v1 42 Users/Resources/private\n' +
                   row('../etc') + row('a//b') + row('x\t') + row('zero', 0) +
                   row('large', 1048577) + row('bad', 'not-a-number'))
        entries = api['entries']
        self.assertEqual(list(entries(invalid)), [])
        plan = row('first name') + row('second') + row('first name')
        self.assertEqual([parts[-1] for parts, _ in entries(plan)], [b'first name', b'second'])
        self.assertEqual(len(list(entries(b''.join(row(i) for i in range(1030))))), 1024)
        self.assertEqual(len(list(entries(b''.join(row(i, 1048576) for i in range(40))))), 32)

    def test_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'root'
            folder = root / 'System/Example.app/Resources'
            folder.mkdir(parents=True)
            (folder / 'valid name').write_bytes(b'abc')
            (folder / 'changed').write_bytes(b'abcd')
            (Path(tmp) / 'other').write_bytes(b'xyz')
            (folder / 'link').symlink_to(Path(tmp) / 'other')
            (folder / 'dir').symlink_to(tmp, target_is_directory=True)
            os.mkfifo(folder / 'pipe')
            plan = Path(tmp) / 'plan'
            plan.write_bytes(b''.join(row(name) for name in (
                'link', 'dir/other', 'pipe', 'changed', 'missing', 'valid name', 'valid name')))
            result = subprocess.run([sys.executable, '-I', '-B', SCRIPT, root, plan],
                                    capture_output=True, timeout=5, check=True)
            self.assertIn(b'files=1 bytes=3 skipped=5', result.stdout)
            self.assertEqual((folder / 'valid name').read_bytes(), b'abc')


if __name__ == '__main__':
    unittest.main()
