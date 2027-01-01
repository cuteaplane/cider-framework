# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise scripts/run-macos-desktop.sh option wiring without booting a guest.

Every launcher run uses a copied script tree, stub bwrap/panel/gpu-host/audio
executables and a temporary fake fullroot, so no real macOS session, device,
key, or deployed binary is touched.
"""
import importlib.util
import json
import os
import plistlib
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "run-macos-desktop.sh"
RESTORE = REPO / "scripts" / "restore-dev-env.sh"

REGISTRY_HELPER_SOURCE = r'''import os, struct

S_END = 0x80000000
S_DICT = 0x01000000
S_ARRAY = 0x02000000
S_NUMBER = 0x04000000
S_SYMBOL = 0x08000000
S_STRING = 0x09000000
S_DATA = 0x0A000000
S_BOOL = 0x0B000000


def _word(out, value):
    out.extend(struct.pack("<I", value))


def _bytes(out, data):
    out.extend(data)
    while len(out) % 4:
        out.append(0)


def _enc(out, value, last=False):
    end = S_END if last else 0
    if isinstance(value, dict):
        _word(out, S_DICT | end | len(value))
        items = list(value.items())
        for i, (key, item) in enumerate(items):
            raw = key.encode() + b"\0"
            _word(out, S_SYMBOL | len(raw))
            _bytes(out, raw)
            _enc(out, item, i == len(items) - 1)
    elif isinstance(value, list):
        _word(out, S_ARRAY | end | len(value))
        for i, item in enumerate(value):
            _enc(out, item, i == len(value) - 1)
    elif isinstance(value, str):
        raw = value.encode()
        _word(out, S_STRING | end | len(raw))
        _bytes(out, raw)
    elif isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        _word(out, S_DATA | end | len(raw))
        _bytes(out, raw)
    elif isinstance(value, bool):
        _word(out, S_BOOL | end | (1 if value else 0))
    elif isinstance(value, int):
        _word(out, S_NUMBER | end | 64)
        out.extend(struct.pack("<Q", value))
    else:
        raise TypeError(value)


def serialize_registry(root):
    out = bytearray(b"\xd3\x00\x00\x00")
    _enc(out, root, True)
    return bytes(out)


def make_registry(model="MacBookPro16,2", board="Mac-5F9802EFE386AA28", battery=False,
                  arm=False, product=None, target="Mac", system_type=2):
    product = product or model
    props = {
        "model": model.encode() + b"\0",
        "compatible": model.encode() + b"\0",
        "board-id": board.encode() + b"\0",
        "product-name": product.encode() + b"\0",
        "target-type": target.encode() + b"\0",
        "system-type": bytes([system_type]),
    }
    if arm:
        root = {"name": "root", "class": "AppleARMPE", "chain": ["IOService"],
                "props": {}, "children": []}
    else:
        children = [{
            "name": model,
            "class": "IOPlatformExpertDevice",
            "chain": ["IOPlatformExpertDevice", "IOService"],
            "props": props,
            "children": [],
        }]
        if battery:
            children.append({
                "name": "AppleSmartBattery",
                "class": "AppleSmartBattery",
                "chain": ["IOService", "IOPMPowerSource", "AppleSmartBattery"],
                "props": {},
                "children": [],
            })
        root = {"name": "root", "class": "IORegistry", "chain": ["IORegistry"],
                "props": {}, "children": children}
    return serialize_registry(root)


def write_idroid(dst, model="MacBookPro16,2", board="Mac-5F9802EFE386AA28",
                 battery=False, product=None, target="Mac", system_type=2,
                 os_version="15.8.3", os_build="24G419"):
    os.makedirs(dst, exist_ok=True)
    product = product or model
    identity = "\n".join([
        "machine=" + model,
        "board=" + model,
        "target_type=" + target,
        "board_id=" + board,
        "product_name=" + product,
        "system_type=" + str(system_type),
        "hostname=Mac",
        "os_version=" + os_version,
        "os_build=" + os_build,
    ]) + "\n"
    platform = "\n".join([
        "model=" + model,
        "board_id=" + board,
        "product_name=" + product,
        "target_type=" + target,
        "system_type=" + str(system_type),
    ]) + "\n"
    with open(os.path.join(dst, "identity"), "w") as f:
        f.write(identity)
    with open(os.path.join(dst, "platform"), "w") as f:
        f.write(platform)
    with open(os.path.join(dst, "registry.bin"), "wb") as f:
        f.write(make_registry(model=model, board=board, battery=battery,
                              product=product, target=target, system_type=system_type))
    with open(os.path.join(dst, "registry.version"), "w") as f:
        f.write("mac-7\n")
'''


def macho_x86_64(cputype=0x01000007):
    # MH_MAGIC_64 (0xfeedfacf, little-endian on disk), CPU type, subtype, MH_BUNDLE.
    return struct.pack("<IiiII", 0xFEEDFACF, cputype, 3, 8, 0) + b"\0" * 32


def make_hal(bundle, executable=macho_x86_64(), plist_executable="iDroidAudio"):
    macos = bundle / "Contents" / "MacOS"
    macos.mkdir(parents=True, exist_ok=True)
    (macos / "iDroidAudio").write_bytes(executable)
    (bundle / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps({"CFBundleExecutable": plist_executable})
    )


class RunMacosDesktopTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.log = self.root / "mock-log"
        self.bin = self.root / "bin"
        self.log.mkdir()
        self.bin.mkdir()

        # Copied repo tree so REPO_ROOT/scripts/cider-battery.py is ours to control.
        self.repo = self.root / "repo"
        (self.repo / "scripts").mkdir(parents=True)
        self.script = self.repo / "scripts" / "run-macos-desktop.sh"
        shutil.copy2(SCRIPT, self.script)
        self.script.chmod(0o755)
        self.battery = self.repo / "scripts" / "cider-battery.py"
        self.battery.write_text(
            f"#!{sys.executable}\n"
            + self._recorder("battery.args", pid="battery.pid")
            + "\n"
        )

        self.registry_helper = self.root / "registry_helper.py"
        self.registry_helper.write_text(REGISTRY_HELPER_SOURCE)
        spec = importlib.util.spec_from_file_location("registry_helper", self.registry_helper)
        self.regmod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.regmod)

        self.fwprep = self.root / "fake-fwprep"
        self._write_exec(
            self.fwprep,
            """
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import registry_helper
args = sys.argv[1:]
log = os.environ["MOCK_LOG"]
with open(os.path.join(log, "fwprep.jsonl"), "a") as f:
    f.write(json.dumps(args) + "\\n")
if args and args[0] == "prepare-session":
    sess = args[args.index("-session-dir") + 1]
    preset = args[args.index("-platform-preset") + 1] if "-platform-preset" in args else "default"
    battery = "-battery" in args
    model = "MacBookPro16,2" if preset == "default" else preset
    board = "Mac-5F9802EFE386AA28"
    if os.environ.get("MOCK_FWPREP_FAIL") == "1":
        print("simulated fwprep failure", file=sys.stderr)
        sys.exit(4)
    dst = os.path.join(sess, "root", "System", "Library", "Caches", "idroid")
    registry_helper.write_idroid(dst, model=model, board=board, battery=battery)
    os.makedirs(os.path.join(sess, "root"), exist_ok=True)
    with open(os.path.join(sess, "root", ".cider-prepared"), "w") as f:
        f.write("{}\\n")
    sys.exit(0)
sys.exit("unexpected fwprep args")
""",
        )

        self.fr = self.root / "fullroot"
        (self.fr / "System" / "Library" / "dyld").mkdir(parents=True)
        self.fr_hal = self.fr / "Library" / "Audio" / "Plug-Ins" / "HAL"
        self.fr_hal.mkdir(parents=True)

        self.stage = self.root / "stage"
        self.state = self.root / "state"

        self.cider = self.root / "fake-cider"
        self.cider.write_text("#!/bin/sh\nexit 99\n")
        self.cider.chmod(0o755)

        self.panel = self.root / "fake-panel"
        self._write_exec(self.panel, self._recorder("panel.args", pid="panel.pid"))

        self.gpu_host = self.root / "fake-gpu-host"
        self._write_exec(
            self.gpu_host,
            """
import json, os, socket, sys, time
args = sys.argv[1:]
log = os.environ["MOCK_LOG"]
with open(os.path.join(log, "gpu-host.args"), "w") as f:
    json.dump({"args": args, "fps_file": os.environ.get("CIDER_FPS_FILE")}, f)
with open(os.path.join(log, "gpu-host.pid"), "w") as f:
    f.write(str(os.getpid()))
if os.environ.get("MOCK_GPU_HOST_FAIL") == "1":
    print("simulated gpu-host startup failure", file=sys.stderr)
    sys.exit(3)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(args[-1])
s.listen(1)
time.sleep(30)
""",
        )

        self.audio_bin = self.root / "fake-cider-audio-linux"
        self._write_exec(self.audio_bin, self._recorder("audio.args", pid="audio.pid"))

        self.hal = self.root / "audio/iDroidAudio.driver"
        make_hal(self.hal)

        self.gpu_bundle = self.root / "gpu/reims-graphics.bundle"
        (self.gpu_bundle / "Contents" / "MacOS").mkdir(parents=True)
        (self.gpu_bundle / "Contents" / "MacOS" / "reims-graphics").write_bytes(
            b"fake x86_64 macho placeholder\n"
        )

        bwrap = self.bin / "bwrap"
        self._write_exec(
            bwrap,
            """
import json, os, sys, time
args = sys.argv[1:]
log = os.environ["MOCK_LOG"]
with open(os.path.join(log, "bwrap.jsonl"), "a") as f:
    f.write(json.dumps(args) + "\\n")
sep = args.index("--")
cmd = args[sep + 1:]
if "--boot-mode" in cmd and "launchd" in cmd:
    for name in filter(None, os.environ.get("MOCK_EXPECT_FILES", "").split(":")):
        path = os.path.join(log, name)
        deadline = time.time() + 5
        while not os.path.exists(path) and time.time() < deadline:
            time.sleep(0.02)
    sys.stdout.write("fake-cider stdout\\n")
    sys.stderr.write("fake-cider stderr\\n")
    sys.exit(int(os.environ.get("MOCK_CIDER_EXIT", "0")))
sys.exit(0)
""",
        )

        self.env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("CIDER_") and k not in ("BASH_ENV", "ENV")
        }
        self.env.update(
            {
                "PATH": str(self.bin) + ":" + os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(self.root / "home"),
                "MOCK_LOG": str(self.log),
                "MOCK_EXPECT_FILES": "",
                "CIDER_FULLROOT": str(self.fr),
                "CIDER_BIN": str(self.cider),
                "CIDER_PANEL_BIN": str(self.panel),
                "CIDER_GPU_HOST": str(self.gpu_host),
                "CIDER_GPU_BUNDLE": str(self.gpu_bundle),
                "CIDER_AUDIO_BIN": str(self.audio_bin),
                "CIDER_AUDIO_HAL": str(self.hal),
                "CIDER_STAGE_DIR": str(self.stage),
                "CIDER_STATE_DIR": str(self.state),
                "CIDER_REGISTRY_BIN": str(self.root / "registry-wake.bin"),
                "CIDER_FWPREP_BIN": str(self.fwprep),
            }
        )

    def tearDown(self):
        self._tmp.cleanup()

    @staticmethod
    def _write_exec(path, body):
        path.write_text(f"#!{sys.executable}\n" + body)
        path.chmod(0o755)

    @staticmethod
    def _recorder(name, pid=None):
        pid_line = (
            f"with open(os.path.join(log, {pid!r}), 'w') as f:\n    f.write(str(os.getpid()))\n"
            if pid
            else ""
        )
        return (
            "import json, os, sys, time\n"
            "log = os.environ['MOCK_LOG']\n"
            f"with open(os.path.join(log, {name!r}), 'w') as f:\n"
            "    json.dump(sys.argv[1:], f)\n"
            + pid_line
            + "time.sleep(30)\n"
        )

    def run_launcher(self, *args, env=None, timeout=20):
        merged = dict(self.env)
        if env:
            merged.update({k: str(v) for k, v in env.items()})
        return subprocess.run(
            ["bash", str(self.script), *args],
            env=merged,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def bwrap_calls(self):
        path = self.log / "bwrap.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line]

    def cider_call(self):
        for call in reversed(self.bwrap_calls()):
            cmd = call[call.index("--") + 1 :]
            if "--boot-mode" in cmd:
                return call, cmd
        self.fail("launcher did not invoke cider through bwrap")

    @staticmethod
    def opt(cmd, name):
        index = cmd.index(name)
        return cmd[index + 1]

    def read_json(self, name):
        return json.loads((self.log / name).read_text())

    def make_seed(self, name="seed", **kwargs):
        seed = self.root / name
        self.regmod.write_idroid(seed, **kwargs)
        return seed

    def state_data(self):
        return self.state / "cider-desktop-data"

    def state_idroid(self):
        return self.state_data() / "sys-caches.upper" / "idroid"

    def prepare_managed_state(self):
        data = self.state_data()
        (data / "sys-caches.upper" / "idroid").mkdir(parents=True, exist_ok=True)
        (data / ".cider-managed").write_text("managed\n")
        return data / "sys-caches.upper" / "idroid"

    def fwprep_calls(self):
        path = self.log / "fwprep.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line]

    def restrict_hal_permissions(self, bundle):
        for d in (bundle, bundle / "Contents", bundle / "Contents" / "MacOS"):
            d.chmod(0o700)
        (bundle / "Contents" / "MacOS" / "iDroidAudio").chmod(0o700)
        (bundle / "Contents" / "Info.plist").chmod(0o600)
        outside = self.root / "outside-hal-export.txt"
        outside.write_text("secret\n")
        outside.chmod(0o600)
        link = bundle / "Contents" / "OutsideLink"
        link.symlink_to(outside)
        return outside

    def assert_audio_overlay_permissions(self, upper, driver_rel):
        self.assertEqual(stat.S_IMODE(upper.lstat().st_mode), 0o755, str(upper))
        for dirpath, dirnames, filenames in os.walk(upper, followlinks=False):
            for name in dirnames:
                path = Path(dirpath) / name
                if path.is_symlink():
                    continue
                self.assertEqual(stat.S_IMODE(path.lstat().st_mode), 0o755, str(path))
            for name in filenames:
                path = Path(dirpath) / name
                if path.is_symlink():
                    continue
                mode = stat.S_IMODE(path.lstat().st_mode)
                self.assertIn(mode, (0o755, 0o644), str(path))
                self.assertEqual(mode & 0o022, 0, str(path))
        driver = upper / driver_rel
        self.assertEqual(stat.S_IMODE(driver.lstat().st_mode), 0o755, str(driver))
        self.assertEqual(
            stat.S_IMODE((driver / "Contents" / "MacOS" / "iDroidAudio").lstat().st_mode),
            0o755,
        )
        self.assertEqual(
            stat.S_IMODE((driver / "Contents" / "Info.plist").lstat().st_mode),
            0o644,
        )
        self.assertTrue((driver / "Contents" / "OutsideLink").is_symlink())

    def assert_no_process(self, pid_name):
        pid_file = self.log / pid_name
        if not pid_file.exists():
            return
        pid = int(pid_file.read_text())
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_default_invocation_keeps_original_geometry_and_no_optional_services(self):
        result = self.run_launcher(env={"MOCK_EXPECT_FILES": "panel.args"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("runner=0", result.stdout)
        self.assertNotIn("gpu_direct=", result.stdout)

        _, cmd = self.cider_call()
        self.assertEqual(self.opt(cmd, "--panel"), "1440x900@140")
        for option in (
            "--refresh",
            "--gpu",
            "--audio-socket",
            "--battery-socket",
        ):
            self.assertNotIn(option, cmd)
        self.assertNotIn("--display", cmd)
        self.assertEqual(cmd[-2:], ["--", "/sbin/launchd"])

        panel = self.read_json("panel.args")
        self.assertEqual(panel[panel.index("--width") + 1], "1440")
        self.assertEqual(panel[panel.index("--height") + 1], "900")
        self.assertFalse((self.log / "gpu-host.args").exists())
        self.assertFalse((self.log / "audio.args").exists())
        self.assertFalse((self.log / "battery.args").exists())
        self.assert_no_process("panel.pid")

    def test_3k60_preset_wires_gpu_direct_geometry_refresh_and_fps_file(self):
        result = self.run_launcher(
            "--3k60",
            env={"MOCK_EXPECT_FILES": "gpu-host.args", "CIDER_KEEP_SESSION": "1"},
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse((self.log / "panel.args").exists(), "gpu-direct must not start the panel")
        self.assertIn("gpu_direct=2880x1800", result.stdout)
        self.assertIn("refresh_target_hz=60", result.stdout)
        fps_line = [l for l in result.stdout.splitlines() if l.startswith("fps_file=")]
        self.assertEqual(len(fps_line), 1, result.stdout)
        fps_file = fps_line[0].split("=", 1)[1]
        self.assertTrue(fps_file.endswith("/logs/fps.txt"), fps_file)
        session = Path(
            [l for l in result.stdout.splitlines() if l.startswith("session=")][0].split("=", 1)[1]
        )

        gpu = self.read_json("gpu-host.args")
        args = gpu["args"]
        self.assertEqual(args[args.index("--guest-arch") + 1], "x86_64")
        self.assertEqual(args[args.index("--surface-ram") + 1], "512")
        self.assertEqual(args[args.index("--mode") + 1], "2880x1800")
        self.assertTrue(args[args.index("--display") + 1].startswith("direct:"))
        self.assertEqual(gpu["fps_file"], fps_file)
        self.assert_no_process("gpu-host.pid")

        # GPU bundle resource is staged only inside this session and overlaid read-only base.
        staged = (
            session
            / "gpu-ext.upper"
            / "reims-graphics.bundle"
            / "Contents"
            / "MacOS"
            / "reims-graphics"
        )
        self.assertEqual(
            staged.read_bytes(),
            (self.gpu_bundle / "Contents" / "MacOS" / "reims-graphics").read_bytes(),
        )
        full_call, cmd = self.cider_call()
        overlay = [
            "--overlay-src",
            str(self.fr / "System" / "Library" / "Extensions"),
            "--overlay",
            str(session / "gpu-ext.upper"),
            str(session / "gpu-ext.work"),
            str(session / "root" / "System" / "Library" / "Extensions"),
        ]
        self.assertIn(" ".join(overlay), " ".join(full_call))
        self.assertEqual(self.opt(cmd, "--panel"), "2880x1800@140")
        self.assertEqual(self.opt(cmd, "--refresh"), "60")
        self.assertTrue(self.opt(cmd, "--gpu").endswith("/gpu.sock"))

    def test_3k60_accepts_3072x1920_and_custom_refresh_and_fps_file(self):
        cases = [
            (
                ["--3k60"],
                {"CIDER_WIDTH": "3072", "CIDER_HEIGHT": "1920"},
                "3072x1920",
                "60",
            ),
            (
                ["--refresh-hz", "120", "--3k60"],
                {"CIDER_GPU_SURFACE_RAM": "768"},
                "2880x1800",
                "60",
            ),
            (
                [],
                {"CIDER_REFRESH_HZ": "90"},
                "2880x1800",
                "90",
            ),
        ]
        for extra_args, extra_env, geometry, hz in cases:
            with self.subTest(extra_args=extra_args, extra_env=extra_env):
                for name in ("gpu-host.args", "bwrap.jsonl", "gpu-host.pid"):
                    (self.log / name).unlink(missing_ok=True)
                args = list(extra_args)
                if "--3k60" not in args:
                    args.append("--3k60")
                env = dict(extra_env)
                env["MOCK_EXPECT_FILES"] = "gpu-host.args"
                result = self.run_launcher(*args, env=env)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(f"gpu_direct={geometry}", result.stdout)
                self.assertIn(f"refresh_target_hz={hz}", result.stdout)
                gpu_args = self.read_json("gpu-host.args")["args"]
                self.assertEqual(gpu_args[gpu_args.index("--mode") + 1], geometry)
                expected_ram = extra_env.get("CIDER_GPU_SURFACE_RAM", "512")
                self.assertEqual(gpu_args[gpu_args.index("--surface-ram") + 1], expected_ram)
                _, cmd = self.cider_call()
                self.assertEqual(self.opt(cmd, "--panel"), geometry + "@140")
                self.assertEqual(self.opt(cmd, "--refresh"), hz)

        # Explicit CIDER_FPS_FILE is honored rather than the session default.
        for name in ("gpu-host.args", "bwrap.jsonl", "gpu-host.pid"):
            (self.log / name).unlink(missing_ok=True)
        fps_path = str(self.root / "custom-fps.txt")
        result = self.run_launcher(
            "--3k60",
            env={"CIDER_FPS_FILE": fps_path, "MOCK_EXPECT_FILES": "gpu-host.args"},
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"fps_file={fps_path}", result.stdout)
        self.assertEqual(self.read_json("gpu-host.args")["fps_file"], fps_path)

    def test_gpu_direct_without_preset_keeps_default_geometry(self):
        result = self.run_launcher("--gpu-direct", env={"MOCK_EXPECT_FILES": "gpu-host.args"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse((self.log / "panel.args").exists())
        gpu_args = self.read_json("gpu-host.args")["args"]
        self.assertEqual(gpu_args[gpu_args.index("--mode") + 1], "1440x900")
        _, cmd = self.cider_call()
        self.assertEqual(self.opt(cmd, "--panel"), "1440x900@140")
        self.assertNotIn("--refresh", cmd)
        self.assertNotIn("refresh_target_hz=", result.stdout)

    def test_edid_pixel_clock_caps_guest_refresh(self):
        result = self.run_launcher(
            "--3k60", "--refresh-hz", "120",
            env={"MOCK_EXPECT_FILES": "gpu-host.args"},
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("--refresh", self.cider_call()[1])
        self.assertEqual(self.opt(self.cider_call()[1], "--refresh"), "60")
        self.assertIn("刷新率调整为 60 Hz", result.stderr)

    def test_hidpi_scale_expands_guest_backing_and_ppi(self):
        result = self.run_launcher(
            env={
                "MOCK_EXPECT_FILES": "panel.args",
                "CIDER_UI_SCALE": "2",
                "CIDER_UI_HIDPI": "1",
            }
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        _, cmd = self.cider_call()
        self.assertEqual(self.opt(cmd, "--panel"), "2880x1800@280")
        panel = self.read_json("panel.args")
        # The Wayland surface stays at the logical size; its buffers scale.
        self.assertEqual(panel[panel.index("--width") + 1], "1440")
        self.assertEqual(panel[panel.index("--height") + 1], "900")

    def test_3k60_does_not_require_panel_binary(self):
        result = self.run_launcher(
            "--3k60",
            env={
                "CIDER_PANEL_BIN": str(self.root / "missing-panel"),
                "MOCK_EXPECT_FILES": "gpu-host.args",
            },
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse((self.log / "panel.args").exists())

    def test_cider_failure_status_is_propagated(self):
        result = self.run_launcher(
            "--3k60",
            env={"MOCK_CIDER_EXIT": "7", "MOCK_EXPECT_FILES": "gpu-host.args"},
        )
        self.assertEqual(result.returncode, 7, result.stdout + result.stderr)
        self.assertIn("runner=7", result.stdout)

        # Invalid refresh reaches cider verbatim; a cider rejection must be the launcher status.
        for name in ("gpu-host.args", "bwrap.jsonl", "gpu-host.pid"):
            (self.log / name).unlink(missing_ok=True)
        result = self.run_launcher(
            "--3k60",
            "--refresh-hz",
            "999",
            env={"MOCK_CIDER_EXIT": "2", "MOCK_EXPECT_FILES": "gpu-host.args"},
        )
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("runner=2", result.stdout)
        _, cmd = self.cider_call()
        self.assertEqual(self.opt(cmd, "--refresh"), "999")

    def test_gpu_host_startup_failure_exits_nonzero_with_log(self):
        result = self.run_launcher("--3k60", env={"MOCK_GPU_HOST_FAIL": "1"})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("gpu-host 未在 5s 内监听", result.stderr)
        self.assertIn("simulated gpu-host startup failure", result.stderr)
        for call in self.bwrap_calls():
            self.assertNotIn("--boot-mode", call)

    def test_missing_gpu_resources_fail_before_launch(self):
        cases = [
            ({"CIDER_GPU_HOST": str(self.root / "missing-gpu-host")}, "gpu-host"),
            (
                {"CIDER_GPU_BUNDLE": str(self.root / "missing.bundle")},
                "reims-graphics.bundle",
            ),
        ]
        for env, needle in cases:
            with self.subTest(env=env):
                (self.log / "bwrap.jsonl").unlink(missing_ok=True)
                result = self.run_launcher("--3k60", env=env)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn(needle, result.stderr)
                self.assertEqual(self.bwrap_calls(), [])

    def test_hardware_options_preserve_offline_default(self):
        for args in (("--wifi",), ("--wifi-control",), ("--usb", "/dev/bus/usb"), ("--usb", "001:002:0", "--usb", "001:003:0")):
            result = self.run_launcher(*args)
            self.assertEqual(result.returncode, 2, result.stderr)
        self.assertFalse((self.log / "bwrap.jsonl").exists())

    def test_hardware_bridge_is_session_local(self):
        hw = self.repo / "ports/host/linux/hardware"
        hw.mkdir(parents=True)
        (hw / "cider-hw").write_text("#!/bin/sh\n")
        self._write_exec(hw / "service.py", """
import socket, sys
sock = socket.socket(socket.AF_UNIX)
sock.bind(sys.argv[2])
sock.listen()
""" + self._recorder("hw.args", pid="hw.pid"))
        (self.fr / "usr/bin").mkdir(parents=True, exist_ok=True)
        self._write_exec(self.fr / "usr/bin/nc", "")
        dns = self.root / "dns"
        self._write_exec(dns, "")
        adapters = self.root / "Settings Libraries"
        adapters.mkdir()
        for api in ("CoreWiFi", "DisplayServices"):
            self._write_exec(adapters / f"Cider{api}.dylib", "")
        result = self.run_launcher("--net", "--wifi-control", "--usb-enumerate", "--bluetooth", "--brightness",
                                   "--usb", "001:002:0", env={"CIDER_IDROID_DNS_BIN": dns,
                                   "CIDER_SETTINGS_DIR": adapters, "CIDER_KEEP_SESSION": "1",
                                   "MOCK_EXPECT_FILES": "hw.args", "CIDER_HEADLESS": "1"})
        self.assertEqual(result.returncode, 0, result.stderr)
        wrap, cmd = self.cider_call()
        session = Path(self.opt(cmd, "--session-dir"))
        self.assertEqual(self.opt(cmd, "--wifi-socket"), str(session / "sockets/wifi.sock"))
        self.assertIn(str(session / "root/CiderHardware"), wrap)
        self.assertNotIn(str(session / "root/Library/PreferencePanes"), wrap)
        for api in ("CoreWiFi", "DisplayServices"):
            self.assertTrue((session / f"hw/Cider{api}.dylib").is_file())
        self.assertIn("CIDER_INTEL_HARDWARE", wrap)
        self.assertIn("CIDER_INTEL_WIFI_CONTROL", wrap)
        self.assertNotIn("/dev/bus/usb", wrap)
        self.assertEqual(self.read_json("hw.args"), [
            "--socket", str(session / "hw/control.sock"), "--wifi-control", "--usb-enumerate",
            "--bluetooth", "--brightness",
            "--usb", "001:002:0", "--wifi-socket", str(session / "sockets/wifi.sock")])
        self.assert_no_process("hw.pid")

    def test_audio_wires_hal_only_into_session_overlay_and_cleans_up(self):
        existing_hal_file = self.fr_hal / "Existing.plist"
        existing_hal_file.write_text("keep existing HAL contents\n")
        outside = self.restrict_hal_permissions(self.hal)
        result = self.run_launcher(
            "--audio",
            env={
                "CIDER_HEADLESS": "1",
                "CIDER_KEEP_SESSION": "1",
                "MOCK_EXPECT_FILES": "audio.args",
            },
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        session = Path(
            [line for line in result.stdout.splitlines() if line.startswith("session=")][0].split("=", 1)[1]
        )
        audio_args = self.read_json("audio.args")
        self.assertEqual(
            audio_args,
            ["--socket", str(session / "sockets" / "audio.sock"), "--backend", "auto", "--wait-ms", "forever"],
        )
        self.assert_no_process("audio.pid")
        self.assertTrue((session / "logs" / "cider-audio.log").exists())

        full_call, cmd = self.cider_call()
        self.assertEqual(
            self.opt(cmd, "--audio-socket"), str(session / "sockets" / "audio.sock")
        )
        self.assertNotIn("--battery-socket", cmd)
        overlay = [
            "--overlay-src",
            str(self.fr / "Library" / "Audio" / "Plug-Ins" / "HAL"),
            "--overlay",
            str(session / "audio-hal.upper"),
            str(session / "audio-hal.work"),
            str(session / "root" / "Library" / "Audio" / "Plug-Ins" / "HAL"),
        ]
        text = " ".join(full_call)
        self.assertIn(" ".join(overlay), text)

        staged = session / "audio-hal.upper" / "iDroidAudio.driver"
        self.assertEqual(
            (staged / "Contents" / "MacOS" / "iDroidAudio").read_bytes(),
            (self.hal / "Contents" / "MacOS" / "iDroidAudio").read_bytes(),
        )
        self.assertTrue((staged / "Contents" / "Info.plist").is_file())
        self.assert_audio_overlay_permissions(session / "audio-hal.upper", "iDroidAudio.driver")
        self.assertEqual(stat.S_IMODE(session.lstat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(outside.lstat().st_mode), 0o600)
        # Original external driver permissions are untouched.
        self.assertEqual(stat.S_IMODE(self.hal.lstat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.hal / "Contents" / "Info.plist").lstat().st_mode), 0o600)
        # Existing HAL directory and its contents stay in the read-only lower layer;
        # persistent state keeps no HAL copy or stale Audio tree.
        self.assertEqual(existing_hal_file.read_text(), "keep existing HAL contents\n")
        persistent = self.state / "cider-desktop-data" / "Library.upper"
        self.assertFalse((persistent / "Audio").exists())

    def test_audio_negative_paths_fail_clearly(self):
        missing_hal = self.root / "missing.driver"
        bad_arm64 = self.root / "arm64/iDroidAudio.driver"
        make_hal(bad_arm64, macho_x86_64(0x0100000C))
        bad_plist = self.root / "badplist/iDroidAudio.driver"
        make_hal(bad_plist, plist_executable="SomethingElse")
        bad_macho = self.root / "notmacho/iDroidAudio.driver"
        make_hal(bad_macho, b"#!/bin/sh\nnot a Mach-O\n")
        missing_info = self.root / "noinfo/iDroidAudio.driver"
        (missing_info / "Contents" / "MacOS").mkdir(parents=True)
        (missing_info / "Contents" / "MacOS" / "iDroidAudio").write_bytes(macho_x86_64())

        cases = [
            ({"CIDER_AUDIO_BIN": str(self.root / "missing-audio-bin")}, "cider-audio-linux"),
            ({"CIDER_AUDIO_HAL": str(missing_hal)}, "iDroidAudio.driver"),
            ({"CIDER_AUDIO_HAL": str(bad_arm64)}, "x86_64 Mach-O"),
            ({"CIDER_AUDIO_HAL": str(bad_plist)}, "CFBundleExecutable"),
            ({"CIDER_AUDIO_HAL": str(bad_macho)}, "x86_64 Mach-O"),
            ({"CIDER_AUDIO_HAL": str(missing_info)}, "Info.plist"),
        ]
        for env, needle in cases:
            with self.subTest(env=env):
                (self.log / "bwrap.jsonl").unlink(missing_ok=True)
                result = self.run_launcher("--audio", env=env)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn(needle, result.stderr)
                self.assertEqual(self.bwrap_calls(), [])

    def test_audio_without_fullroot_hal_mounts_over_plug_ins_without_pollution(self):
        shutil.rmtree(self.fr_hal)
        components = self.fr / "Library" / "Audio" / "Plug-Ins" / "Components"
        components.mkdir(parents=True)
        (components / "Existing.component").write_text("keep\n")
        outside = self.restrict_hal_permissions(self.hal)

        result = self.run_launcher(
            "--audio",
            env={
                "CIDER_HEADLESS": "1",
                "CIDER_KEEP_SESSION": "1",
                "MOCK_EXPECT_FILES": "audio.args",
            },
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        session = Path(
            [line for line in result.stdout.splitlines() if line.startswith("session=")][0].split("=", 1)[1]
        )
        full_call, cmd = self.cider_call()
        self.assertEqual(
            self.opt(cmd, "--audio-socket"), str(session / "sockets" / "audio.sock")
        )
        overlay = [
            "--overlay-src",
            str(self.fr / "Library" / "Audio" / "Plug-Ins"),
            "--overlay",
            str(session / "audio-hal.upper"),
            str(session / "audio-hal.work"),
            str(session / "root" / "Library" / "Audio" / "Plug-Ins"),
        ]
        self.assertIn(" ".join(overlay), " ".join(full_call))

        staged = session / "audio-hal.upper" / "HAL" / "iDroidAudio.driver"
        self.assertEqual(
            (staged / "Contents" / "MacOS" / "iDroidAudio").read_bytes(),
            (self.hal / "Contents" / "MacOS" / "iDroidAudio").read_bytes(),
        )
        self.assertTrue((staged / "Contents" / "Info.plist").is_file())
        self.assert_audio_overlay_permissions(session / "audio-hal.upper", "HAL/iDroidAudio.driver")
        self.assertEqual(stat.S_IMODE(session.lstat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(outside.lstat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.hal.lstat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.hal / "Contents" / "Info.plist").lstat().st_mode), 0o600)
        # Read-only source is unchanged, and no Audio/HAL tree is created in persistent state.
        self.assertFalse(self.fr_hal.exists())
        self.assertEqual((components / "Existing.component").read_text(), "keep\n")
        persistent = self.state / "cider-desktop-data" / "Library.upper"
        self.assertFalse((persistent / "Audio").exists())

    def test_audio_rejects_symlink_hal_or_ancestor_escaping_fullroot(self):
        outside = self.root / "outside-hal"
        outside.mkdir()
        shutil.rmtree(self.fr_hal)
        self.fr_hal.symlink_to(outside)
        result = self.run_launcher("--audio", env={"CIDER_HEADLESS": "1"})
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("符号链接", result.stderr)
        self.assertEqual(self.bwrap_calls(), [])

        # A Plug-Ins ancestor symlink escaping the read-only fullroot is also rejected.
        (self.log / "bwrap.jsonl").unlink(missing_ok=True)
        self.fr_hal.unlink()
        plug_ins = self.fr / "Library" / "Audio" / "Plug-Ins"
        shutil.rmtree(plug_ins)
        outside_plugins = self.root / "outside-plug-ins"
        outside_plugins.mkdir()
        plug_ins.symlink_to(outside_plugins)
        result = self.run_launcher("--audio", env={"CIDER_HEADLESS": "1"})
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("符号链接", result.stderr)
        self.assertEqual(self.bwrap_calls(), [])

    def test_audio_and_battery_are_ignored_without_flags(self):
        result = self.run_launcher(
            env={
                "CIDER_AUDIO_BIN": str(self.root / "missing-audio-bin"),
                "CIDER_AUDIO_HAL": str(self.root / "missing.driver"),
                "MOCK_EXPECT_FILES": "panel.args",
            }
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse((self.log / "audio.args").exists())
        self.assertFalse((self.log / "battery.args").exists())

    def test_battery_wires_socket_script_socket_and_cleans_up(self):
        result = self.run_launcher(
            "--battery",
            env={
                "CIDER_HEADLESS": "1",
                "CIDER_KEEP_SESSION": "1",
                "MOCK_EXPECT_FILES": "battery.args",
            },
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        session = Path(
            [line for line in result.stdout.splitlines() if line.startswith("session=")][0].split("=", 1)[1]
        )
        self.assertEqual(
            self.read_json("battery.args"),
            ["--socket", str(session / "sockets" / "battery.sock")],
        )
        _, cmd = self.cider_call()
        self.assertEqual(
            self.opt(cmd, "--battery-socket"), str(session / "sockets" / "battery.sock")
        )
        self.assertNotIn("--audio-socket", cmd)
        self.assertTrue((session / "logs" / "cider-battery.log").exists())
        self.assert_no_process("battery.pid")

    def test_battery_requires_bridge_script(self):
        self.battery.unlink()
        result = self.run_launcher("--battery")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("cider-battery.py", result.stderr)
        self.assertEqual(self.bwrap_calls(), [])

    def test_explicit_seed_deploys_all_fwprep_artifacts_and_beats_legacy_registry(self):
        seed = self.make_seed("external-seed", battery=False)
        legacy = self.root / "legacy-wake.bin"
        legacy.write_bytes(b"legacy registry must not override explicit seed")
        (self.root / "idroid-seed").mkdir()
        self.regmod.write_idroid(self.root / "idroid-seed", battery=True)
        staged = self.prepare_managed_state()
        (staged / "keep-user-state").write_text("keep\n")

        result = self.run_launcher(
            "--seed",
            str(seed),
            env={
                "CIDER_HEADLESS": "1",
                "CIDER_REGISTRY_BIN": str(legacy),
            },
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for name in ("identity", "platform", "registry.bin", "registry.version"):
            self.assertEqual((staged / name).read_bytes(), (seed / name).read_bytes(), name)
        self.assertEqual((staged / "keep-user-state").read_text(), "keep\n")
        self.assertEqual(self.fwprep_calls(), [])

    def test_explicit_seed_env_is_not_overridden_and_allows_legacy_identity(self):
        seed = self.make_seed("env-seed")
        (seed / "platform").unlink()
        legacy = self.root / "legacy-wake.bin"
        legacy.write_bytes(b"legacy")
        staged = self.prepare_managed_state()
        (staged / "platform").write_text("model=stale\nboard_id=Mac-0000000000000000\n")

        result = self.run_launcher(
            env={
                "CIDER_HEADLESS": "1",
                "CIDER_IDROID_SEED": str(seed),
                "CIDER_REGISTRY_BIN": str(legacy),
            }
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((staged / "identity").read_bytes(), (seed / "identity").read_bytes())
        self.assertEqual((staged / "registry.bin").read_bytes(), (seed / "registry.bin").read_bytes())
        self.assertFalse((staged / "platform").exists(), "stale platform must not shadow legacy seed")

    def test_missing_or_incomplete_seed_fails_before_launch(self):
        bad_seed = self.make_seed("incomplete-seed")
        (bad_seed / "registry.bin").unlink()
        cases = [
            (["--seed", str(self.root / "missing-seed")], "--seed"),
            (["--seed", str(bad_seed)], "registry.bin"),
        ]
        for args, needle in cases:
            with self.subTest(args=args):
                (self.log / "bwrap.jsonl").unlink(missing_ok=True)
                result = self.run_launcher(*args, env={"CIDER_HEADLESS": "1"})
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn(needle, result.stderr)
                self.assertEqual(self.bwrap_calls(), [])

    def test_profile_generates_and_deploys_coherent_artifacts(self):
        result = self.run_launcher("--profile", "default", env={"CIDER_HEADLESS": "1"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.fwprep_calls()
        self.assertEqual(len(calls), 1, calls)
        args = calls[0]
        self.assertEqual(args[0], "prepare-session")
        self.assertEqual(args[args.index("-platform-preset") + 1], "default")
        self.assertNotIn("-battery", args)

        staged = self.state_idroid()
        for name in ("identity", "platform", "registry.bin", "registry.version"):
            self.assertTrue((staged / name).is_file(), name)
        self.assertIn("model=MacBookPro16,2", (staged / "platform").read_text())
        self.assertEqual(
            (staged / "registry.bin").read_bytes(),
            self.regmod.make_registry(),
        )

    def test_profile_mismatch_with_explicit_seed_fails(self):
        seed = self.make_seed(
            "mini-seed",
            model="Macmini8,1",
            board="Mac-7BA5B2DFE22DDD8C",
            system_type=1,
        )
        result = self.run_launcher(
            "--seed",
            str(seed),
            "--profile",
            "MacBookPro16,2",
            env={"CIDER_HEADLESS": "1"},
        )
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("MacBookPro16,2", result.stderr)
        self.assertEqual(self.bwrap_calls(), [])

    def test_fwprep_generation_failure_exits_before_launch(self):
        result = self.run_launcher(
            "--profile",
            "default",
            env={"CIDER_HEADLESS": "1", "MOCK_FWPREP_FAIL": "1"},
        )
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("fwprep", result.stderr)
        self.assertEqual(self.bwrap_calls(), [])

    def test_battery_requires_battery_enabled_intel_registry(self):
        seed = self.make_seed("no-battery-seed", battery=False)
        result = self.run_launcher(
            "--battery",
            "--seed",
            str(seed),
            env={"CIDER_HEADLESS": "1"},
        )
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("AppleSmartBattery", result.stderr)
        self.assertEqual(self.bwrap_calls(), [])

    def test_battery_with_battery_seed_deploys_and_wires_socket(self):
        seed = self.make_seed("battery-seed", battery=True)
        result = self.run_launcher(
            "--battery",
            "--seed",
            str(seed),
            env={
                "CIDER_HEADLESS": "1",
                "MOCK_EXPECT_FILES": "battery.args",
            },
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        staged = self.state_idroid()
        self.assertEqual((staged / "registry.bin").read_bytes(), (seed / "registry.bin").read_bytes())
        self.assertTrue((self.log / "battery.args").exists())
        self.assertEqual(self.fwprep_calls(), [])

    def test_profile_battery_generation_passes_battery_flag(self):
        result = self.run_launcher(
            "--profile",
            "default",
            "--battery",
            env={"CIDER_HEADLESS": "1", "MOCK_EXPECT_FILES": "battery.args"},
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.fwprep_calls()
        self.assertEqual(len(calls), 1, calls)
        self.assertIn("-platform-preset", calls[0])
        self.assertIn("-battery", calls[0])
        self.assertEqual(
            (self.state_idroid() / "registry.bin").read_bytes(),
            self.regmod.make_registry(battery=True),
        )

    def test_legacy_default_still_uses_registry_wake_and_preserves_persistent_state(self):
        staged = self.prepare_managed_state()
        (staged / "identity").write_text("old-persistent-identity\n")
        (staged / "keep-user-file").write_text("keep\n")
        sibling_seed = self.root / "idroid-seed"
        self.regmod.write_idroid(sibling_seed, battery=True)
        legacy = self.root / "registry-wake.bin"
        legacy.write_bytes(self.regmod.make_registry(model="MacBookPro16,2", battery=True))

        result = self.run_launcher(env={"CIDER_HEADLESS": "1"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((staged / "identity").read_text(), "old-persistent-identity\n")
        self.assertEqual((staged / "keep-user-file").read_text(), "keep\n")
        self.assertEqual((staged / "registry.bin").read_bytes(), legacy.read_bytes())
        self.assertEqual(self.fwprep_calls(), [])

    def test_restore_help_lists_profile_and_battery_options(self):
        result = subprocess.run(
            ["bash", str(RESTORE), "--help"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for option in ("--profile", "--battery", "CIDER_PLATFORM_PROFILE"):
            self.assertIn(option, result.stdout)

    def test_bad_arguments_exit_with_usage_status(self):
        for args in (
            ["--unknown"],
            ["--refresh-hz"],
            ["--refresh-hz="],
            ["--state-dir"],
            ["--state-dir="],
        ):
            with self.subTest(args=args):
                result = self.run_launcher(*args)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        missing_root = self.run_launcher(env={"CIDER_FULLROOT": str(self.root / "no-root")})
        self.assertEqual(missing_root.returncode, 2, missing_root.stdout + missing_root.stderr)

    def test_help_lists_new_options(self):
        result = self.run_launcher("--help")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for option in ("--3k60", "--audio", "--battery", "CIDER_AUDIO_HAL", "CIDER_FPS_FILE", "--profile", "--seed"):
            self.assertIn(option, result.stdout)


if __name__ == "__main__":
    unittest.main()
