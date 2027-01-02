# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise removal using only disposable installations and a private debconf DB."""

import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from ui import firmware, launcher, removal, systems
from ui.test_systems import make_system, put

DEBIAN = Path(__file__).resolve().parents[1] / "packaging/debian"


class RemovalTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.enterContext(patch.dict(os.environ, HOME=tmp.name, XDG_DATA_HOME="", CIDER_SYSTEMS_DIR=""))
        self.enterContext(patch.object(systems, "progress"))
        self.source = self.home / "external"
        make_system(self.source, firmware.release("24G90"))

    def install(self):
        return Path(systems.install(self.source, "x86_64")["root"]).parent

    def test_ntfs_managed_state_is_local_and_included_in_confirmed_removal(self):
        folder = self.install()
        state = folder / "state"
        cfg = dict(rootDir=str(folder / "root"), mode="desktop", stateDir=str(state))
        with patch.object(firmware, "filesystem_type", return_value=b"ntfs3"):
            local = removal.local_state(folder)
            self.assertEqual(launcher.runtime_defaults(cfg), {"stateDir": str(local)})
            self.assertFalse(launcher.runtime_defaults(dict(cfg, stateDir="/explicit")))
            self.assertFalse(launcher.runtime_defaults(dict(cfg, arch="arm64e")))
            put(state, "existing", b"saved")
            self.assertFalse(launcher.runtime_defaults(cfg))
        put(local, "cider-desktop-data/.cider-managed", b"")
        put(local, "cider-desktop-data/iso-Users/saved", b"test")
        work = local / "cider-desktop-data/private.work/work"
        work.mkdir(parents=True)
        work.chmod(0)
        with patch.object(removal, "mountpoints", return_value=[local / "mount"]):
            self.assertFalse(removal.inventory())
        items = removal.inventory()
        self.assertIn(str(folder), items)
        removal.remove(items, removal.token(items))
        self.assertFalse(local.exists())
        self.assertFalse(folder.exists())

    def test_only_managed_copies(self):
        self.assertFalse(removal.inventory())
        first = self.install()
        put(first, "state/saved", b"account")
        put(first, ".root.cider-view/example", b"data")
        put(self.home, "share/file", b"private")
        (first / "state/share").symlink_to(self.home / "share")
        (first / "root/usr/lib").chmod(0o555)
        put(first.parent, ".downloads/24G90.ipsw", b"partial")
        custom = self.home / "another drive/Cider Systems"
        custom.mkdir(parents=True)
        with patch.dict(os.environ, CIDER_SYSTEMS_DIR=str(custom)):
            second = self.install()
        items = removal.inventory()
        self.assertEqual(set(items), {str(first), str(second)})
        removal.remove(items, removal.token(items))
        self.assertFalse(first.exists())
        self.assertFalse(second.exists())
        self.assertTrue((first.parent / ".downloads/24G90.ipsw").is_file())
        self.assertTrue((self.source / "usr/lib/dyld").is_file())
        self.assertEqual((self.home / "share/file").read_bytes(), b"private")

    def test_previous_custom_library_and_unmanaged_root(self):
        custom = self.home / "disk with spaces/Cider Systems"
        custom.mkdir(parents=True)
        folder = self.install().rename(custom / "x86_64-abcdef123456")
        config = {"libraryDir": str(custom), "rootDir": str(self.source)}
        put(self.home, ".config/cider-framework/launcher.json", json.dumps(config).encode())
        self.assertEqual(list(removal.inventory()), [str(folder)])
        (folder / "system.json").write_text("{}")
        self.assertFalse(removal.inventory())

    def test_busy_changed_and_mounted_are_kept(self):
        first = self.install()
        original = removal.inventory()
        with removal.session(first / "root"):
            self.assertFalse(removal.inventory())
            with self.assertRaises(BlockingIOError):
                removal.remove(original, removal.token(original))
        with patch.object(removal, "mountpoints", return_value=[first / "state/host"]):
            self.assertFalse(removal.inventory())
        second = self.install()
        with self.assertRaises(ValueError):
            removal.remove(removal.inventory(), removal.token(original))
        self.assertTrue(first.is_dir())
        self.assertTrue(second.is_dir())

    def test_symlinks_and_unknown_contents_are_not_targets(self):
        folder = self.install()
        moved = folder.rename(self.home / "other")
        folder.symlink_to(moved)
        self.assertFalse(removal.inventory())
        folder.unlink()
        moved.rename(folder)
        (folder / "state").rmdir()
        (folder / "state").symlink_to(self.source)
        self.assertFalse(removal.inventory())
        (folder / "state").unlink()
        (folder / "state").mkdir()
        put(folder, "unexpected", b"not Cider")
        self.assertFalse(removal.inventory())

    @unittest.skipUnless(os.getuid() and Path("/usr/share/debconf/frontend").is_file()
                         and shutil.which("script"), "needs unprivileged user and Debian tools")
    def test_debconf_interactive(self):
        # Simulate the already-dropped UID. No system database or sudo is used.
        prerm = (DEBIAN / "prerm").read_text()
        prerm = prerm[:prerm.index("helper=")] + "helper=" + shlex.quote(removal.__file__) + """
as_owner() {
    /usr/bin/python3 -I -B "$helper" "$@" </dev/null 3>&-
}
""" + prerm[prerm.index(". /usr/share/debconf/confmodule"):]
        script = self.home / "cider-framework.prerm"
        script.write_text(prerm)
        script.chmod(0o755)
        shutil.copyfile(DEBIAN / "templates", self.home / "cider-framework.templates")
        conf = self.home / "debconf.conf"
        conf.write_text(f"""Config: local
Templates: questions

Name: local
Driver: File
Filename: {self.home}/answers.dat

Name: questions
Driver: File
Filename: {self.home}/templates.dat
""")

        def run(action="remove", reply="yes", frontend="teletype", locale="C.UTF-8"):
            env = dict(HOME=str(self.home), SUDO_UID=str(os.getuid()), DEBCONF_SYSTEMRC=str(conf),
                       DEBIAN_FRONTEND=frontend, PATH="/usr/bin:/bin", LC_ALL=locale, TERM="dumb")
            result = subprocess.run(["script", "-qec", f"./cider-framework.prerm {action}", "/dev/null"],
                                    cwd=self.home, env=env, input=reply + "\n", text=True, timeout=10,
                                    stderr=subprocess.STDOUT, stdout=subprocess.PIPE)
            self.assertEqual(result.returncode, 0, result.stdout)
            return result.stdout

        self.assertNotIn("Permanently", run())
        first = self.install()
        for action in ("upgrade 1.2", "failed-upgrade 1.2", "remove in-favour other 1"):
            self.assertNotIn("Permanently", run(action))
        self.assertNotIn("Permanently", run(frontend="noninteractive"))
        self.assertTrue(first.exists())
        self.assertIn("Permanently delete 1", run(reply="no"))
        self.assertTrue(first.exists())
        self.assertIn("Permanently delete 1", run())
        self.assertFalse(first.exists())
        second = self.install()
        self.assertIn("Permanently delete 1", run(reply="no"))
        self.assertTrue(second.exists())
        if "zh_CN.utf8" in subprocess.check_output(["locale", "-a"], text=True):
            self.assertIn("套 macOS", run(reply="n", locale="zh_CN.UTF-8"))
            self.assertTrue(second.exists())
