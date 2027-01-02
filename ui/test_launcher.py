# SPDX-License-Identifier: GPL-3.0-or-later
"""Isolated unit tests for ui/launcher.py.

Only temporary roots, scripts and executables are used; no desktop session or
real firmware is started.
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ui import launcher

LAUNCHER = Path(launcher.__file__)


def write_executable(path: Path, body: str = "#!/bin/sh\nexit 0\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return path


def run_launcher(action: str, payload: str):
    return subprocess.run(
        [sys.executable, "-u", str(LAUNCHER), action, payload], capture_output=True, text=True, check=False
    )


class LauncherTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.root = self.tmp / "root"
        (self.root / "usr" / "lib").mkdir(parents=True)
        (self.root / "usr" / "lib" / "dyld").touch()
        (self.root / "System" / "Library" / "dyld").mkdir(parents=True)
        (self.root / "sbin").mkdir(parents=True)
        (self.root / "sbin" / "launchd").write_text("", encoding="utf-8")
        self.runner = write_executable(self.tmp / "build" / "upstream" / "cider")
        self.config = {
            "mode": "cli",
            "rootDir": str(self.root),
            "runner": str(self.runner),
            "stateDir": str(self.tmp / "state"),
            "resolution": "1440x900",
            "graphics": "panel",
            "command": "/usr/bin/uname -m",
            "audio": False,
            "network": False,
            "battery": False,
        }
        self.env = {"PATH": os.environ.get("PATH", "")}

    def make_desktop(self):
        panel = write_executable(self.tmp / "build" / "host" / "linux" / "panel" / "cider-panel-wayland")
        audio_bin = write_executable(self.tmp / "build" / "host" / "linux" / "audio" / "cider-audio-linux")
        repo = self.tmp / "repo"
        write_executable(repo / "scripts" / "run-macos-desktop.sh")
        cfg = dict(self.config, mode="desktop", graphics="panel")
        write_executable(self.tmp / "bin" / "bwrap")
        env = {"PATH": str(self.tmp / "bin"), "CIDER_STAGE_DIR": str(self.tmp / "stage")}
        return cfg, env, repo, panel, audio_bin

    def test_share_is_explicit_and_intel_only(self):
        cfg, env, repo, *_ = self.make_desktop()
        share = self.tmp / "shared folder"
        share.mkdir()
        env.update(CIDER_SHARE_DIR=str(share), CIDER_SHARE_WRITE="1")
        self.assertNotIn("CIDER_SHARE_DIR", launcher.prepare(cfg, env, repo)[3])
        for writable in (False, True):
            config = dict(cfg, shareDir=str(share), shareWritable=writable)
            issues, _, _, child = launcher.prepare(config, env, repo)
            self.assertFalse(issues)
            self.assertEqual(child["CIDER_SHARE_WRITE"], "1" if writable else "0")
            issues, _, cmd, _ = launcher.prepare(dict(config, mode="cli"), env, repo)
            self.assertFalse(issues)
            target = cmd.index("/run/cider-cli/root/Users/Shared/Cider")
            self.assertEqual(cmd[target - 2:target], ["--bind" if writable else "--ro-bind", str(share)])
        for opts in (dict(shareDir=str(self.root)), dict(shareDir=str(self.tmp)),
                     dict(shareDir=str(share), arch="arm64e"), dict(shareDir=str(Path.home()))):
            issues, _, cmd, _ = launcher.prepare(dict(cfg, **opts), env, repo)
            self.assertTrue(issues)
            self.assertIsNone(cmd)

    def test_arm_desktop_uses_cryptex_and_own_overlay(self):
        cfg, env, repo, *_ = self.make_desktop()
        cfg.update(arch="arm64e", graphics="direct", network=True)
        (self.root / "System/Library/dyld").rmdir()
        (self.root / "System/Cryptexes/OS/System/Library/dyld").mkdir(parents=True)
        script = write_executable(repo / "scripts/run-macos27-arm64e-desktop.sh")
        self.assertTrue(launcher.prepare(cfg, env, repo)[0])
        bundle = self.tmp / "reims-graphics.bundle"
        write_executable(bundle / "Contents/MacOS/reims-graphics")
        env.update(CIDER_GPU_HOST=str(write_executable(self.tmp / "host")), CIDER_GPU_BUNDLE=str(bundle))
        issues, _, cmd, child = launcher.prepare(cfg, env, repo)
        self.assertFalse(issues)
        self.assertEqual(cmd[0], str(script))
        self.assertIn("--gpu-direct", cmd)
        self.assertIn("--net", cmd)
        self.assertEqual(child["CIDER_ARM64E_BUNDLE"], str(bundle))
        self.assertNotIn("CIDER_STATE_DIR", child)

    def test_ui_selects_local_preset_and_respects_explicit_paths(self):
        repo = self.tmp / "test repo"
        script = repo / "scripts/cider-ui.sh"
        write_executable(script, (LAUNCHER.parents[1] / "scripts/cider-ui.sh").read_text())
        for asset in ("ui/test.qml", "DCommon/Widgets/DButton.qml", "DCommon/Common/Style.qml"):
            path = repo / asset
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        write_executable(repo / "bin/qs", '#!/bin/sh\necho "$CIDER_BIN"\n')
        runner = write_executable(repo / "build/linux/upstream/cider")
        env = dict(self.env, PATH=f"{repo}/bin:{self.env['PATH']}",
                   XDG_RUNTIME_DIR=str(self.tmp), CIDER_DCOMMON_DIR=str(repo / "DCommon"),
                   CIDER_UI_CONFIG=str(self.tmp / "launcher.json"))
        for overrides, expected in (
            ({}, runner),
            ({"CIDER_PORTS_BUILD_DIR": "/custom"}, "/custom/upstream/cider"),
            ({"CIDER_BIN": "/explicit", "CIDER_PORTS_BUILD_DIR": "/custom"}, "/explicit"),
        ):
            with self.subTest(overrides=overrides):
                output = subprocess.check_output([script], env={**env, **overrides}, text=True)
                self.assertEqual(output.strip(), str(expected))

        write_executable(repo / "bin/qs", '#!/bin/sh\necho "$QT_PLUGIN_PATH"\n')
        data = self.tmp / "user data"
        plugins = data / "cider-framework/qt-plugins"
        lib = "wayland-graphics-integration-server/libqt-wayland-compositor-linux-dmabuf-unstable-v1.so"
        env.update(XDG_DATA_HOME=str(data), QT_PLUGIN_PATH="/explicit")

        def plugin_path():
            return subprocess.check_output([script], env=env, text=True).strip()

        self.assertEqual(plugin_path(), "/explicit")
        write_executable(plugins / lib)
        self.assertEqual(plugin_path(), f"/explicit:{plugins}")
        local = repo / "build/cider-ui-qt/plugins"
        write_executable(local / lib)
        self.assertEqual(plugin_path(), f"{local}:/explicit")

    def test_installed_runtime_migrates_only_development_defaults(self):
        cfg, env, repo, *_ = self.make_desktop()
        old = "/tmp/cider-ports-build/"
        cfg.update(runner=old + "upstream/cider", components={
            "CIDER_PANEL_BIN": old + launcher.PANEL_REL, "CIDER_AUDIO_HAL": "/chosen/hal"})
        self.assertFalse(launcher.runtime_defaults(cfg, repo))
        info = repo / "share/cider/build.txt"
        info.parent.mkdir(parents=True)
        info.write_text("panel=wayland")
        runner = write_executable(repo / "bin/cider")
        panel = write_executable(repo / "bin/cider-panel-wayland")
        cfg.update(launcher.runtime_defaults(cfg, repo))
        self.assertEqual(cfg["runner"], str(runner))
        self.assertEqual(cfg["components"], {"CIDER_AUDIO_HAL": "/chosen/hal"})
        issues, _, _, child = launcher.prepare(cfg, env, repo)
        self.assertFalse(issues)
        self.assertEqual(child["CIDER_PANEL_BIN"], str(panel))
        self.assertFalse(launcher.runtime_defaults(cfg, repo))
        cfg.update(runner="/custom/cider", components={"CIDER_PANEL_BIN": "/custom/panel"})
        self.assertFalse(launcher.runtime_defaults(cfg, repo))

    def test_installed_runtime_companions(self):
        cfg, env, repo, *_ = self.make_desktop()
        prefix = self.tmp / "installed"
        info = prefix / "share/cider/build.txt"
        info.parent.mkdir(parents=True)
        info.write_text("panel=wayland\n")
        cfg["runner"] = str(write_executable(prefix / "bin/cider"))
        panel = write_executable(prefix / "bin/cider-panel-wayland")
        audio = write_executable(prefix / "bin/cider-audio-linux")
        issues, _, _, actual = launcher.prepare(cfg, env, repo)
        self.assertEqual(issues, [])
        self.assertEqual(actual["CIDER_PANEL_BIN"], str(panel))
        self.assertEqual(actual["CIDER_AUDIO_BIN"], str(audio))
        panel.unlink()
        issues, *_ = launcher.prepare(cfg, env, repo)
        self.assertTrue(any(str(panel) in issue for issue in issues))

    def test_cli_quoting_and_command_validation(self):
        cfg = dict(self.config, command="/bin/echo 'hello world' \"it's\" plain")
        issues, preview, cmd, _env = launcher.prepare(cfg, self.env)
        self.assertEqual(issues, [])
        expected = [
            str(self.runner),
            "--root",
            str(self.root),
            "--dyld",
            "--",
            "/bin/echo",
            "hello world",
            "it's",
            "plain",
        ]
        self.assertEqual(cmd, expected)
        self.assertEqual(preview, shlex.join(expected))
        self.assertEqual(shlex.split(preview), expected)

        for command, expected_text in (
            ("uname -m", "绝对路径"),
            ("/bin/echo 'unterminated", "无法解析"),
            ("", "不能为空"),
        ):
            with self.subTest(command=command):
                issues, preview, cmd, _env = launcher.prepare(dict(self.config, command=command), self.env)
                self.assertTrue(any(expected_text in issue for issue in issues), issues)
                self.assertEqual(preview, "")
                self.assertIsNone(cmd)

    def test_arm64e_cli_uses_unified_runner(self):
        cfg = dict(self.config, arch="arm64e", command="/bin/echo 'argument with spaces'")
        issues, preview, cmd, _env = launcher.prepare(cfg, self.env)
        expected = [str(self.runner), "--arch", "arm64e", "--root", str(self.root),
                    "--dyld", "--", "/bin/echo", "argument with spaces"]
        self.assertEqual(issues, [])
        self.assertEqual(cmd, expected)
        self.assertEqual(shlex.split(preview), expected)

        session = self.tmp / "cider-prepared"
        session.mkdir(mode=0o700)
        (session / "root").mkdir()
        cfg.update(sessionDir=str(session))
        cfg.pop("rootDir")
        issues, preview, cmd, _env = launcher.prepare(cfg, self.env)
        expected = [str(self.runner), "--arch", "arm64e", "--session-dir", str(session),
                    "--dyld", "--", "/bin/echo", "argument with spaces"]
        self.assertEqual(issues, [])
        self.assertEqual(cmd, expected)

        issues, _preview, cmd, _env = launcher.prepare(dict(cfg, mode="desktop"), self.env)
        self.assertTrue(any("ARM64e" in issue for issue in issues))
        self.assertIsNone(cmd)
        issues, _preview, cmd, _env = launcher.prepare(dict(cfg, arch="unknown"), self.env)
        self.assertTrue(any("架构" in issue for issue in issues))
        self.assertIsNone(cmd)

    def test_cli_does_not_require_desktop_fields(self):
        cfg = {
            "mode": "cli",
            "rootDir": str(self.root),
            "runner": str(self.runner),
            "command": "/usr/bin/uname -m",
        }
        issues, preview, cmd, _env = launcher.prepare(cfg, self.env)
        self.assertEqual(issues, [])
        self.assertEqual(cmd[0], str(self.runner))
        self.assertIn("--dyld", preview)

    def test_validation_edges(self):
        cases = [
            ({"extra": True}, "未知配置项"),
            ({"mode": "gui"}, "模式"),
            ({"mode": "desktop", "graphics": "mesa"}, "图形模式"),
            ({"mode": "desktop", "resolution": "1440*900"}, "分辨率"),
            ({"mode": "desktop", "audio": "false"}, "布尔值"),
            ({"runner": "cider"}, "运行器"),
        ]
        for patch, expected in cases:
            with self.subTest(patch=patch):
                issues, _preview, _cmd, _env = launcher.prepare(dict(self.config, **patch), self.env)
                self.assertTrue(any(expected in issue for issue in issues), issues)

        cli_root = self.tmp / "cli-root"
        cli_root.mkdir()
        issues, _preview, _cmd, _env = launcher.prepare(dict(self.config, rootDir=str(cli_root)), self.env)
        self.assertTrue(any("usr/lib/dyld" in issue for issue in issues), issues)

        desktop_root = self.tmp / "desktop-root"
        (desktop_root / "System" / "Library" / "dyld").mkdir(parents=True)
        issues, _preview, _cmd, _env = launcher.prepare(
            dict(self.config, mode="desktop", rootDir=str(desktop_root)), self.env
        )
        self.assertTrue(any("sbin/launchd" in issue for issue in issues), issues)

        not_exec = self.tmp / "not-exec"
        not_exec.write_text("#!/bin/sh\n", encoding="utf-8")
        issues, _preview, _cmd, _env = launcher.prepare(dict(self.config, runner=str(not_exec)), self.env)
        self.assertTrue(any("不可执行" in issue for issue in issues), issues)

    def test_disabled_flags_and_env_overrides(self):
        custom_panel, custom_audio = str(self.tmp / "custom-panel"), str(self.tmp / "custom-audio")
        custom_stage, custom_gpu = str(self.tmp / "custom-stage"), str(self.tmp / "custom-gpu-host")
        env = {
            "PATH": self.env["PATH"],
            "CIDER_NET": "1",
            "CIDER_GPU": "1",
            "CIDER_GPU_DIRECT": "1",
            "CIDER_AUDIO": "1",
            "CIDER_BATTERY": "1",
            "CIDER_PANEL_BIN": custom_panel,
            "CIDER_AUDIO_BIN": custom_audio,
            "CIDER_STAGE_DIR": custom_stage,
            "CIDER_GPU_HOST": custom_gpu,
        }
        cfg = dict(self.config, mode="desktop", graphics="panel")
        _issues, _preview, _cmd, out = launcher.prepare(cfg, env)
        self.assertEqual((out["CIDER_NET"], out["CIDER_GPU"], out["CIDER_GPU_DIRECT"]), ("0", "0", "0"))
        self.assertEqual((out["CIDER_AUDIO"], out["CIDER_BATTERY"]), ("0", "0"))
        self.assertEqual(out["CIDER_PANEL_BIN"], custom_panel)
        self.assertEqual(out["CIDER_AUDIO_BIN"], custom_audio)
        self.assertEqual(out["CIDER_STAGE_DIR"], custom_stage)
        self.assertEqual(out["CIDER_GPU_HOST"], custom_gpu)

        enabled = dict(cfg, graphics="direct", audio=True, network=True, battery=True)
        _issues, _preview, _cmd, out = launcher.prepare(enabled, env)
        self.assertEqual((out["CIDER_NET"], out["CIDER_GPU"], out["CIDER_GPU_DIRECT"]), ("1", "1", "1"))
        self.assertEqual((out["CIDER_AUDIO"], out["CIDER_BATTERY"]), ("1", "1"))

        _issues, _preview, _cmd, inferred = launcher.prepare(cfg, {"PATH": self.env["PATH"]})
        self.assertEqual(
            inferred["CIDER_PANEL_BIN"],
            str(self.tmp / "build" / "host" / "linux" / "panel" / "cider-panel-wayland"),
        )
        self.assertEqual(
            inferred["CIDER_AUDIO_BIN"],
            str(self.tmp / "build" / "host" / "linux" / "audio" / "cider-audio-linux"),
        )

    def test_desktop_preview_and_path_protection(self):
        cfg, env, repo, panel, audio_bin = self.make_desktop()
        cfg["stateDir"] = str(self.tmp / "state with spaces")
        issues, preview, cmd, out = launcher.prepare(cfg, env, repo)
        self.assertEqual(issues, [])
        script = str(repo / "scripts" / "run-macos-desktop.sh")
        self.assertEqual(cmd, [script])
        self.assertEqual(out["CIDER_FULLROOT"], str(self.root))
        self.assertEqual(out["CIDER_BIN"], str(self.runner))
        self.assertEqual(out["CIDER_STATE_DIR"], cfg["stateDir"])
        self.assertEqual((out["CIDER_WIDTH"], out["CIDER_HEIGHT"]), ("1440", "900"))
        self.assertEqual((out["CIDER_GPU"], out["CIDER_GPU_DIRECT"]), ("0", "0"))
        self.assertEqual(out["CIDER_NET"], "0")
        self.assertEqual(out["CIDER_PANEL_BIN"], str(panel))
        self.assertEqual(out["CIDER_AUDIO_BIN"], str(audio_bin))

        tokens = shlex.split(preview)
        self.assertEqual(tokens[0], "env")
        assignments, index = {}, 1
        while index < len(tokens) and "=" in tokens[index]:
            key, value = tokens[index].split("=", 1)
            assignments[key] = value
            index += 1
        self.assertEqual(tokens[index:], [script])
        self.assertEqual(assignments["CIDER_STATE_DIR"], cfg["stateDir"])
        self.assertEqual(assignments["CIDER_NET"], "0")
        self.assertEqual(assignments["CIDER_PANEL_BIN"], str(panel))

        issues, _preview, _cmd, _env = launcher.prepare(
            dict(cfg, stateDir=str(self.root / "state")), env, repo
        )
        self.assertTrue(any("状态目录" in issue and "macOS 根目录" in issue for issue in issues), issues)
        issues, _preview, _cmd, _env = launcher.prepare(
            cfg, dict(env, CIDER_STAGE_DIR=str(self.root / "stage")), repo
        )
        self.assertTrue(any("暂存目录" in issue and "macOS 根目录" in issue for issue in issues), issues)

        link = self.tmp / "link"
        link.symlink_to(self.root / "usr")
        issues, *_ = launcher.prepare(dict(cfg, stateDir=str(link / ".." / "data")), env, repo)
        self.assertTrue(any("状态目录" in issue for issue in issues), issues)

        allowed = dict(cfg, stateDir=str(repo / "build" / "state"))
        allowed_env = dict(env, CIDER_STAGE_DIR=str(repo / "build" / "stage"))
        issues, _preview, _cmd, _env = launcher.prepare(allowed, allowed_env, repo)
        self.assertEqual(issues, [])

    def test_advanced_desktop_options(self):
        cfg, env, repo, panel, _ = self.make_desktop()
        seed = self.tmp / "seed"
        seed.mkdir()
        for name in ("identity", "registry.bin"):
            (seed / name).touch()
        custom = write_executable(self.tmp / "custom panel")
        cfg.update(
            refreshHz=120,
            timeoutMinutes=15,
            keepSession=True,
            profile="MacBookPro16,2",
            seedDir=str(seed),
            windowTitle="工位 A",
            components={"CIDER_PANEL_BIN": str(custom)},
        )
        env["CIDER_PANEL_BIN"] = str(panel)
        issues, *_ = launcher.prepare(cfg, env, repo)
        self.assertTrue(any("platform" in issue for issue in issues))
        (seed / "platform").touch()
        issues, preview, _, actual = launcher.prepare(cfg, env, repo)
        self.assertEqual(issues, [])
        for key, value in {
            "CIDER_REFRESH_HZ": "120",
            "CIDER_TIMEOUT": "15m",
            "CIDER_KEEP_SESSION": "1",
            "CIDER_TITLE": "工位 A",
            "CIDER_PLATFORM_PROFILE": "MacBookPro16,2",
            "CIDER_IDROID_SEED": str(seed),
            "CIDER_PANEL_BIN": str(custom),
        }.items():
            self.assertEqual(actual[key], value)
            self.assertIn(f"{key}={value}", shlex.split(preview))
        for invalid in (
            {"refreshHz": 241},
            {"refreshHz": 14},
            {"timeoutMinutes": -1},
            {"components": {"PATH": "/tmp"}},
            {"seedDir": "relative"},
        ):
            with self.subTest(invalid=invalid):
                self.assertTrue(launcher.prepare({**cfg, **invalid}, env, repo)[0])

    def test_restore_only_offered_for_unprepared_script_paths(self):
        cfg, env, *_ = self.make_desktop()
        mount = self.tmp / "mount"
        device = self.tmp / "source"
        device.touch()
        env.update(CIDER_APFS_DEV=str(device), CIDER_FULLROOT=str(mount),
                   CIDER_PORTS_BUILD_DIR=str(self.tmp / "build"))
        self.assertFalse(launcher.restore_device(cfg, env))
        cfg["rootDir"] = str(mount)
        self.assertEqual(launcher.restore_device(cfg, env), str(device))
        self.assertFalse(launcher.restore_device(dict(cfg, mode="cli"), env))
        self.assertFalse(launcher.restore_device(dict(cfg, runner="/other/cider"), env))
        mount.mkdir()
        (mount / "existing").touch()
        self.assertFalse(launcher.restore_device(cfg, env))

    def test_desktop_display_is_private_and_cli_is_unchanged(self):
        cfg, env, repo, *_ = self.make_desktop()
        env.update(CIDER_UI_DISPLAY="/run/example/display", WAYLAND_SOCKET="7",
                   WAYLAND_DISPLAY="wayland-1", CIDER_HEADLESS="1")
        for graphics in ("panel", "gpu", "direct"):
            *_, actual = launcher.prepare(dict(cfg, graphics=graphics), env, repo)
            self.assertEqual(actual["WAYLAND_DISPLAY"], env["CIDER_UI_DISPLAY"])
            self.assertNotIn("WAYLAND_SOCKET", actual)
            self.assertEqual(actual["CIDER_HEADLESS"], "0")
        *_, cli = launcher.prepare(self.config, env, repo)
        self.assertEqual(cli, env)

    def test_hidpi_resolution_backing_scale(self):
        cfg, env, repo, *_ = self.make_desktop()
        cases = (
            ("1440x900", 2, "2", "1"),
            ("2880x1800", 2, "1", "0"),
            ("1440x900", 1, "1", "0"),
            ("1440x900", 1.5, "2", "1"),
        )
        for resolution, screen_scale, scale, hidpi in cases:
            with self.subTest(resolution=resolution, screenScale=screen_scale):
                issues, _preview, _cmd, out = launcher.prepare(
                    dict(cfg, resolution=resolution, screenScale=screen_scale), env, repo
                )
                self.assertEqual(issues, [])
                self.assertEqual((out["CIDER_WIDTH"], out["CIDER_HEIGHT"]), tuple(resolution.split("x")))
                self.assertEqual((out["CIDER_UI_SCALE"], out["CIDER_UI_HIDPI"]), (scale, hidpi))
        for resolution, screen_scale, render_scale, scale, hidpi in (
            ("1440x900", 2, 1, "1", "0"),
            ("1440x900", 2, 2, "2", "1"),
            ("1440x900", 1, 2, "2", "1"),
        ):
            with self.subTest(resolution=resolution, screenScale=screen_scale, renderScale=render_scale):
                issues, _preview, _cmd, out = launcher.prepare(
                    dict(cfg, resolution=resolution, screenScale=screen_scale, renderScale=render_scale), env, repo
                )
                self.assertEqual(issues, [])
                self.assertEqual((out["CIDER_UI_SCALE"], out["CIDER_UI_HIDPI"]), (scale, hidpi))
        for invalid in (0, -1, "2", True, float("nan")):
            with self.subTest(invalid=invalid):
                self.assertTrue(launcher.prepare(dict(cfg, screenScale=invalid), env, repo)[0])
        for invalid in (-1, 5, "2", True):
            with self.subTest(renderScale=invalid):
                self.assertTrue(launcher.prepare(dict(cfg, renderScale=invalid), env, repo)[0])
        self.assertTrue(launcher.prepare(
            dict(cfg, resolution="2560x1600", screenScale=1, renderScale=2), env, repo
        )[0])
        result = json.loads(run_launcher("check", json.dumps(dict(
            cfg, resolution="1440x900", screenScale=2, refreshHz=120
        ))).stdout)
        self.assertEqual(result["guestScale"], 2)
        display = result["display"]
        self.assertEqual((display["logicalWidth"], display["logicalHeight"]), (1440, 900))
        self.assertEqual((display["backingWidth"], display["backingHeight"]), (2880, 1800))
        self.assertEqual((display["scale"], display["hidpi"], display["ppi"]), (2, True, 280))
        self.assertTrue(display["refreshLimited"])
        self.assertEqual(display["effectiveRefreshHz"], 60)
        result = json.loads(run_launcher("check", json.dumps(dict(
            cfg, resolution="1440x900", screenScale=2, renderScale=1, refreshHz=120
        ))).stdout)
        display = result["display"]
        self.assertEqual((display["backingWidth"], display["backingHeight"]), (1440, 900))
        self.assertEqual((display["scale"], display["hidpi"], display["ppi"]), (1, False, 140))
        self.assertFalse(display["refreshLimited"])
        self.assertEqual(display["effectiveRefreshHz"], 120)

    def test_custom_display_and_debug(self):
        cfg, env, repo, *_ = self.make_desktop()
        for resolution in ("320x200", "3072x1920", "7680x4320"):
            issues, _, _, actual = launcher.prepare(dict(cfg, resolution=resolution, verbose=True), env, repo)
            self.assertEqual(issues, [])
            self.assertEqual(actual["CIDER_WIDTH"] + "x" + actual["CIDER_HEIGHT"], resolution)
            for key in ("CIDER_GPU_VERBOSE", "CIDER_PANEL_STATS", "CIDER_KEEP_SESSION"):
                self.assertEqual(actual[key], "1")
        for resolution in ("319x200", "320x199", "7681x4320", "7680x4321"):
            self.assertTrue(launcher.prepare(dict(cfg, resolution=resolution), env, repo)[0])

    def test_inspect_guest_version(self):
        import plistlib

        path = self.root / "System/Library/CoreServices/SystemVersion.plist"
        path.parent.mkdir(parents=True)
        version = {"ProductName": "macOS", "ProductVersion": "15.8.3", "ProductBuildVersion": "24H241"}
        path.write_bytes(plistlib.dumps(version, fmt=plistlib.FMT_BINARY))
        result = json.loads(run_launcher("check", json.dumps(self.config)).stdout)
        self.assertIn("15.8.3", result["facts"]["guest"])
        self.assertEqual(result["facts"]["build"], "24H241")
        outside = self.tmp / "outside.plist"
        path.rename(outside)
        path.symlink_to(outside)
        result = json.loads(run_launcher("check", json.dumps(self.config)).stdout)
        self.assertNotIn("15.8.3", result["facts"]["guest"])

    def test_check_and_run_subprocess_contract(self):
        valid = run_launcher("check", json.dumps(self.config))
        self.assertEqual(valid.returncode, 0, valid.stderr)
        lines = valid.stdout.splitlines()
        self.assertEqual(len(lines), 1, valid.stdout)
        data = json.loads(lines[0])
        self.assertEqual(data["issues"], [])
        self.assertIn("--dyld", data["preview"])

        bad_cfg = dict(self.config, command="uname -m")
        checked = run_launcher("check", json.dumps(bad_cfg))
        self.assertEqual(checked.returncode, 0, checked.stderr)
        data = json.loads(checked.stdout)
        self.assertTrue(data["issues"])
        self.assertEqual(data["preview"], "")

        marker = self.tmp / "should-not-run"
        bad_cfg["runner"] = str(
            write_executable(self.tmp / "marker-runner", f"#!/bin/sh\ntouch '{marker}'\n")
        )
        failed = run_launcher("run", json.dumps(bad_cfg))
        self.assertEqual(failed.returncode, 2)
        self.assertEqual(failed.stdout, "")
        self.assertIn("错误", failed.stderr)
        self.assertIn("绝对路径", failed.stderr)
        self.assertFalse(marker.exists())

        malformed = run_launcher("check", "{")
        self.assertEqual(malformed.returncode, 0)
        self.assertTrue(json.loads(malformed.stdout)["issues"])


if __name__ == "__main__":
    unittest.main()
