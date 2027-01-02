# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the Test workflow's path filter on source-only pull requests."""

import os
from pathlib import Path
import re
import subprocess
import tempfile
import textwrap
import unittest

WORKFLOW = Path(__file__).resolve().parents[1] / '.github/workflows/test.yml'


class TestPlan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = WORKFLOW.read_text(encoding='utf-8')
        match = re.search(r'^      - id: filter\n        run: \|\n((?:^          .*\n)+)',
                          source, re.MULTILINE)
        if match is None:
            raise AssertionError('Test workflow plan/filter run block not found')
        cls.plan = textwrap.dedent(match[1])

    def gates(self, path):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)

            def git(*args):
                subprocess.run(['git', '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
                                '-c', 'commit.gpgsign=false', *args], cwd=repo, check=True,
                               capture_output=True, text=True, timeout=10)

            git('init', '-q')
            git('commit', '--allow-empty', '-m', 'base')
            target = repo / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text('synthetic change\n', encoding='utf-8')
            git('add', '--', path)
            git('commit', '-m', 'source-only change')
            output = repo / 'workflow-output'
            subprocess.run(['bash', '-e', '-c', self.plan], cwd=repo, check=True,
                           capture_output=True, text=True, timeout=10,
                           env=dict(os.environ, GITHUB_EVENT_NAME='pull_request', RUNNER_TEMP=directory,
                                    GITHUB_OUTPUT=str(output)))
            return dict(row.split('=', 1) for row in output.read_text(encoding='utf-8').splitlines())

    def test_host_and_firmware_changes_are_independent(self):
        for path in ('kernel/gpu.cpp', 'gpu/host/control_wait.hpp', 'scripts/cider-battery.py',
                     'tests/host/test_gpu_unconfirmed_swap.py', 'ports/api/guest_memory.h',
                     'gpu/sources.lock', 'gpu/patches/reims-vgpu/series', 'scripts/gpu-sources.sh'):
            with self.subTest(path=path):
                actual = self.gates(path)
                self.assertEqual(actual['host_py'], 'true')
                self.assertEqual(actual['fwprep'], 'false')
        actual = self.gates('tools/fwprep/with-apfs.sh')
        self.assertEqual(actual, dict(fwprep='true', shell='true', host_py='false', ui='false'))

    def test_linux_scripts_do_not_require_a_guest(self):
        self.assertEqual(self.gates('images/linux/build-initrd.sh'),
                         dict(fwprep='false', shell='true', host_py='false', ui='false'))

    def test_ports_suites(self):
        from scripts.ci.ports_paths import classify
        for path, expected in (
            ('CMakeLists.txt', (True, True)),
            ('CMakePresets.json', (True, True)),
            ('ports/cmake/runtime.cmake', (True, True)),
            ('tests/ports/A1/entry.cpp', (True, False)),
            ('ports/arch/x86_64/image/image.cpp', (True, False)),
            ('ports/arch/arm64/vm/guest_memory.cpp', (True, True)),
            ('ports/upstream.lock', (True, True)),
            ('guest/installer/adhoc_sign.h', (True, True)),
            ('ports/upstream/devices/display/mobile_display.cpp', (False, True)),
            ('ports/unrosetta2/README.md', (False, False)),
        ):
            with self.subTest(path=path):
                self.assertEqual(classify(path)[:2], expected)

    def test_debian_build_selects_installation_checks(self):
        self.assertEqual(self.gates('packaging/debian/build.sh'),
                         dict(fwprep='true', shell='true', host_py='false', ui='true'))

    def test_launcher_changes_select_launcher_tests(self):
        for path in ('ui/launcher.py', 'ui/shell.qml', 'ui/DesktopDisplay.qml', 'scripts/cider-ui.sh'):
            with self.subTest(path=path):
                actual = self.gates(path)
                self.assertEqual(actual['ui'], 'true')
        self.assertEqual(self.gates('scripts/cider-ui.sh')['shell'], 'true')
        self.assertEqual(self.gates('ui/shell.qml')['host_py'], 'false')

    def test_desktop_scripts_select_host_python_tests(self):
        for path in ('scripts/run-macos-desktop.sh', 'scripts/run-macos27-arm64e-desktop.sh',
                     'scripts/restore-dev-env.sh'):
            with self.subTest(path=path):
                actual = self.gates(path)
                self.assertEqual(actual['host_py'], 'true')
                self.assertEqual(actual['shell'], 'true')
                self.assertEqual(actual['ui'], 'false')

    def test_unrelated_docs_do_not_select_host_python(self):
        actual = self.gates('docs/development.md')
        self.assertEqual(actual['host_py'], 'false')
        self.assertEqual(actual['ui'], 'false')

    def test_existing_test_file_still_selects_host_python(self):
        self.assertEqual(self.gates('tests/host/test_cpu_refresh_limit.py')['host_py'], 'true')


if __name__ == '__main__':
    unittest.main()
