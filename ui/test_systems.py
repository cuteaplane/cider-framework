# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise installation and recovery offline with synthetic files."""
import hashlib
import io
import os
from pathlib import Path
import plistlib
import struct
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

from ui import firmware, systems


def put(root, path, data):
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_bytes(data)


def make_system(root, item, cache=True):
    arch = item["arch"]
    put(root, "usr/lib/dyld", struct.pack("<II", 0xfeedfacf, systems.ARCHES[arch][0]) + bytes(24))
    put(root, "sbin/launchd", b"stub")
    put(root, "System/Library/CoreServices/SystemVersion.plist", plistlib.dumps({
        "ProductVersion": item["version"], "ProductBuildVersion": item["buildid"]}))
    if cache:
        put(root, "System/Library/dyld/dyld_shared_cache_" + arch, b"dyld_v1  " + arch.encode() + b"\0")


class SystemsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.source = self.base / "test mac"
        self.item = firmware.release("24G90")
        self.start_patch = patch.dict(os.environ, HOME=str(self.base), XDG_DATA_HOME=str(self.base), CIDER_SYSTEMS_DIR="")
        self.start_patch.start()
        self.addCleanup(self.start_patch.stop)
        self.log = patch.object(systems, "progress")
        self.log.start()
        self.addCleanup(self.log.stop)

    def test_catalog(self):
        self.assertEqual([(i["version"].split(".")[0], i["arch"]) for i in firmware.RELEASES],
                         [("15", "x86_64"), ("26", "x86_64"), ("27", "arm64e")])
        for item in firmware.RELEASES:
            self.assertTrue(item["url"].startswith("https://updates.cdn-apple.com/"))
            self.assertIn(item["buildid"], item["url"])
            self.assertEqual(len(bytes.fromhex(item["sha256sum"])), 32)
        with self.assertRaises(ValueError):
            firmware.release("../unsafe")

    def test_two_imports_separate_and_source_untouched(self):
        make_system(self.source, self.item)
        put(self.source, "Users/private", b"untouched")
        first, second = [systems.install(self.source, "x86_64") for _ in range(2)]
        self.assertNotEqual(first["state"], second["state"])
        self.assertCountEqual(list(systems.systems()), [first, second])
        self.assertFalse((Path(first["root"]) / "Users/private").exists())
        self.assertEqual((self.source / "Users/private").read_bytes(), b"untouched")
        with self.assertRaises(ValueError):
            systems.install(Path(first["root"]), "x86_64")
        with self.assertRaises(ValueError):
            systems.install(self.source, "arm64e")
        os.environ["CIDER_SYSTEMS_DIR"] = str(self.base / "another drive")
        self.assertFalse(list(systems.systems()))
        os.environ["CIDER_SYSTEMS_DIR"] = str(self.source / "library")
        with self.assertRaises(ValueError):
            systems.install(self.source, "x86_64")
        self.assertFalse(systems.library().exists())

    def test_interrupt_does_not_publish(self):
        make_system(self.source, self.item)
        with patch.object(systems, "run", side_effect=InterruptedError), self.assertRaises(InterruptedError):
            systems.install(self.source, "x86_64")
        self.assertFalse(list(systems.library().iterdir()))

    def test_intel_local_ipsw(self):
        for build in ("24G90", "25G83"):
            item = firmware.release(build)
            source = self.source.with_suffix(".ipsw")
            entries = {"OS": "root.dmg.aea", "Cryptex1,SystemOS": "os.dmg", "Cryptex1,AppOS": "app.dmg"}
            identity = {"Info": {"DeviceClass": "j313ap"}, "Manifest":
                        {k: {"Info": {"Path": v}} for k, v in entries.items()}}
            manifest = {"ProductVersion": item["version"], "ProductBuildVersion": build,
                        "BuildIdentities": [identity]}
            with zipfile.ZipFile(source, "w") as archive:
                archive.writestr("BuildManifest.plist", plistlib.dumps(manifest))
                for member in entries.values():
                    archive.writestr(member, b"stub")
            fixture = dict(item, filesize=source.stat().st_size,
                           sha256sum=hashlib.sha256(source.read_bytes()).hexdigest())

            def extract(command):
                self.assertEqual(command[1:4], ["extract", "-intel-ipsw", source])
                member, dest = command[-2:]
                dest.mkdir()
                if member == "root.dmg.aea":
                    make_system(dest, item, cache=False)
                elif member == "os.dmg":
                    put(dest, "System/Library/dyld/dyld_shared_cache_x86_64", b"dyld_v1  x86_64\0")

            with patch.object(firmware, "RELEASES", [fixture]), patch.object(systems, "tool", str), \
                    patch.object(systems, "run", side_effect=extract) as run:
                result = systems.install(source, "x86_64")
                self.assertEqual(run.call_count, 3)
                self.assertEqual(result["build"], build)
                self.assertTrue((Path(result["root"]) / "System/Library/dyld").is_dir())
                self.assertTrue(source.is_file())

    def test_arm_uses_seekable_stdin_and_private_stage(self):
        item = firmware.release("26B131")
        source = self.source.with_suffix(".ipsw")
        source.write_bytes(b"stub")

        def extract(command, stdin):
            self.assertEqual(command[1:5], ["install", "-local-ipsw", "-device", "MacBookAir10,1"])
            self.assertTrue(stdin.seekable())
            self.assertFalse(stdin.writable())
            dest = command[command.index("-root") + 1]
            self.assertTrue(dest.is_relative_to(systems.library()))
            make_system(dest, item)

        with patch.object(systems, "tool", str), patch.object(systems, "run", side_effect=extract):
            self.assertEqual(systems.install(source, "arm64e", item)["build"], "26B131")
            with self.assertRaises(ValueError):
                systems.install(source, "arm64e", dict(item, buildid="wrong"))
        self.assertEqual(len(list(systems.systems())), 1)

    def test_resume_and_retry_install_without_network(self):
        data = b"test-data"
        item = dict(self.item, filesize=len(data), sha256sum=hashlib.sha256(data).hexdigest())
        path = self.base / ".downloads/24G90.ipsw"
        put(self.base, ".downloads/24G90.ipsw", data[:4])
        reply = io.BytesIO(data[4:])
        reply.url, reply.status, reply.headers = item["url"], 206, {"Content-Range": "bytes 4-8/9"}
        install = Mock(side_effect=[ValueError("failed"), "complete"])
        with patch.object(firmware.urllib.request, "urlopen", return_value=reply) as fetch:
            with self.assertRaisesRegex(ValueError, "failed"):
                firmware.download(item, self.base, Mock(), install)
            self.assertEqual(fetch.call_args.args[0].get_header("Range"), "bytes=4-")
            self.assertEqual(path.read_bytes(), data)
            self.assertEqual(firmware.download(item, self.base, Mock(), install), "complete")
            fetch.assert_called_once()
        self.assertFalse(path.exists())
        install.assert_called_with(path, item["arch"], item)

    def test_bad_digest_never_installs(self):
        item = dict(self.item, filesize=4)
        put(self.base, ".downloads/24G90.ipsw", b"oops")
        install = Mock()
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            firmware.download(item, self.base, Mock(), install)
        install.assert_not_called()
        self.assertFalse((self.base / ".downloads/24G90.ipsw").exists())
