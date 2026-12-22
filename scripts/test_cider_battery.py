# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for scripts/cider-battery.py against Linux sysfs and Unix sockets."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

SCRIPTS = Path(__file__).resolve().parent
SCRIPT = SCRIPTS / "cider-battery.py"
REPO_ROOT = SCRIPTS.parent
CLI = [sys.executable, "scripts/cider-battery.py"]
REAL_SYSFS = Path("/sys/class/power_supply")

spec = importlib.util.spec_from_file_location("cider_battery", SCRIPT)
cider_battery = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = cider_battery
spec.loader.exec_module(cider_battery)

RECORD = struct.Struct("<I9i")
MAGIC = 0x54424449


def write_supply(root: Path, name: str, **attrs) -> Path:
    directory = root / name
    directory.mkdir(parents=True, exist_ok=True)
    for key, value in attrs.items():
        (directory / key).write_text(f"{value}\n", encoding="utf-8")
    return directory


def read_record(conn: socket.socket, timeout: float = 5.0) -> bytes:
    conn.settimeout(timeout)
    data = bytearray()
    while len(data) < 40:
        chunk = conn.recv(40 - len(data))
        if not chunk:
            raise EOFError(f"connection closed after {len(data)} bytes")
        data.extend(chunk)
    return bytes(data)


def decode(raw: bytes):
    magic, percent, status, plugged, present, temperature, voltage, current, charge, cycles = (
        RECORD.unpack(raw)
    )
    return {
        "magic": magic,
        "percent": percent,
        "status": status,
        "plugged": plugged,
        "present": present,
        "temperature": temperature,
        "voltage": voltage,
        "current": current,
        "charge": charge,
        "cycles": cycles,
    }


def direct_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def direct_int(path: Path) -> int | None:
    text = direct_text(path)
    if text is None:
        return None
    try:
        return int(text, 10)
    except ValueError:
        return None


class RecordAssertions:
    def assertValidRecord(self, raw: bytes, msg=None):
        self.assertEqual(len(raw), 40, msg)
        self.assertEqual(raw[:4], b"IDBT", msg)
        decoded = decode(raw)
        self.assertEqual(decoded["magic"], MAGIC, msg)
        fields = decoded
        self.assertGreaterEqual(fields["percent"], 0, msg)
        self.assertLessEqual(fields["percent"], 100, msg)
        self.assertGreaterEqual(fields["status"], 1, msg)
        self.assertLessEqual(fields["status"], 5, msg)
        self.assertGreaterEqual(fields["plugged"], 0, msg)
        self.assertIn(fields["present"], (0, 1), msg)
        self.assertGreaterEqual(fields["temperature"], -2731, msg)
        self.assertLessEqual(fields["temperature"], 2000, msg)
        self.assertGreaterEqual(fields["voltage"], 0, msg)
        self.assertLessEqual(fields["voltage"], 100000, msg)
        self.assertGreaterEqual(fields["current"], -100000, msg)
        self.assertLessEqual(fields["current"], 100000, msg)
        self.assertGreaterEqual(fields["charge"], -1, msg)
        self.assertGreaterEqual(fields["cycles"], -1, msg)
        return fields

    def assertRealHostSimilar(self, raw: bytes, msg=None):
        got = self.assertValidRecord(raw, msg)
        expected = cider_battery.read_report(REAL_SYSFS)
        self.assertEqual(got["plugged"], expected.plugged, msg)
        self.assertEqual(got["present"], expected.present, msg)
        self.assertEqual(got["status"], expected.status, msg)
        self.assertEqual(got["cycles"], expected.cycles, msg)
        self.assertLessEqual(abs(got["percent"] - expected.percent), 1, msg)
        self.assertLessEqual(abs(got["temperature"] - expected.temperature), 10, msg)
        self.assertLessEqual(abs(got["voltage"] - expected.voltage), 500, msg)
        self.assertLessEqual(abs(got["current"] - expected.current), 100, msg)
        if expected.charge < 0:
            self.assertEqual(got["charge"], -1, msg)
        else:
            self.assertLessEqual(abs(got["charge"] - expected.charge), 200, msg)


class ProtocolLayoutTest(unittest.TestCase):
    def test_record_is_40_bytes_little_endian_idbt(self):
        self.assertEqual(cider_battery.IDBT_STRUCT.size, 40)
        report = cider_battery.Report(42, 2, 3, 1, 315, 12345, -1500, 2500, 321)
        raw = report.pack()
        self.assertEqual(
            raw,
            struct.pack("<I9i", 0x54424449, 42, 2, 3, 1, 315, 12345, -1500, 2500, 321),
        )
        self.assertEqual(raw[:4], b"IDBT")
        self.assertEqual(raw[4:8], b"*\x00\x00\x00")


class SysfsReportTest(RecordAssertions, unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name) / "power_supply"

    def report(self):
        return cider_battery.read_report(self.root)

    def test_units_direction_plugged_and_optional_values(self):
        write_supply(self.root, "AC", type="Mains", online=1)
        write_supply(self.root, "USB0", type="USB", online=1)
        write_supply(self.root, "USB1", type="USB_DCP", online=0)
        write_supply(self.root, "WIRELESS", type="Wireless", online=1)
        write_supply(
            self.root,
            "BAT0",
            type="Battery",
            present=1,
            status="Charging",
            capacity=42,
            voltage_now=12345678,
            current_now=-1234567,
            charge_now=2500500,
            cycle_count=321,
            temp=315,
            energy_now=999999999,
            energy_full=999999999,
        )
        report = self.report()
        raw = report.pack()
        fields = self.assertValidRecord(raw)
        self.assertEqual(fields["percent"], 42)
        self.assertEqual(fields["status"], 2)
        self.assertEqual(fields["plugged"], 1 | 2 | 4)
        self.assertEqual(fields["present"], 1)
        self.assertEqual(fields["temperature"], 315)
        self.assertEqual(fields["voltage"], 12345)
        # Charging status turns a vendor-negative current into positive.
        self.assertEqual(fields["current"], 1234)
        self.assertEqual(fields["charge"], 2500)
        self.assertEqual(fields["cycles"], 321)

    def test_status_mapping(self):
        cases = {
            "Unknown": 1,
            "Charging": 2,
            "Discharging": 3,
            "Not charging": 4,
            "Full": 5,
            "nonsense": 1,
            "": 1,
        }
        for index, (text, expected) in enumerate(cases.items()):
            with self.subTest(status=text):
                root = Path(self._tmp.name) / f"ps-status-{index}"
                write_supply(root, "BAT0", type="Battery", present=1, status=text, capacity=50)
                self.assertEqual(cider_battery.read_report(root).status, expected)
        root = Path(self._tmp.name) / "ps-missing-status"
        write_supply(root, "BAT0", type="Battery", present=1, capacity=50)
        self.assertEqual(cider_battery.read_report(root).status, 1)

    def test_current_direction_by_status_and_power_fallback(self):
        cases = [
            # status, attrs, expected current mA
            ("Charging", {"current_now": 1500000, "voltage_now": 12000000}, 1500),
            ("Charging", {"current_now": -1500000, "voltage_now": 12000000}, 1500),
            ("Discharging", {"current_now": -2500999, "voltage_now": 12000000}, -2500),
            ("Discharging", {"current_now": 2500999, "voltage_now": 12000000}, -2500),
            ("Full", {"current_now": 500999, "voltage_now": 12000000}, 500),
            (
                "Discharging",
                {"power_now": 30000000, "voltage_now": 15000000},
                -2000,
            ),
            (
                "Charging",
                {"power_now": -30000000, "voltage_now": 15000000},
                2000,
            ),
            ("Full", {"power_now": 15000000, "voltage_now": 15000000}, 1000),
            ("Discharging", {"power_now": 30000000}, 0),
            ("Discharging", {"power_now": 30000000, "voltage_now": 0}, 0),
        ]
        for index, (status, attrs, expected) in enumerate(cases):
            with self.subTest(status=status, attrs=attrs):
                root = Path(self._tmp.name) / f"direction-{index}"
                write_supply(
                    root,
                    "BAT0",
                    type="Battery",
                    present=1,
                    status=status,
                    capacity=50,
                    **attrs,
                )
                self.assertEqual(cider_battery.read_report(root).current, expected)

    def test_energy_and_charge_fallbacks(self):
        write_supply(
            self.root,
            "BAT0",
            type="Battery",
            present=1,
            status="Discharging",
            energy_now=33510000,
            energy_full=67020000,
            voltage_now=13067000,
            current_now=-1000000,
        )
        report = self.report()
        self.assertValidRecord(report.pack())
        self.assertEqual(report.percent, 33510000 * 100 // 67020000)
        self.assertEqual(report.charge, 33510000 * 1000 // 13067000)
        self.assertEqual(report.voltage, 13067)
        self.assertEqual(report.current, -1000)

        root = Path(self._tmp.name) / "charge-priority"
        write_supply(
            root,
            "BAT0",
            type="Battery",
            present=1,
            charge_now=1234000,
            charge_full=5000000,
            energy_now=67020000,
            energy_full=67020000,
            voltage_now=13067000,
        )
        report = cider_battery.read_report(root)
        self.assertEqual(report.percent, 1234000 * 100 // 5000000)
        self.assertEqual(report.charge, 1234)

        root = Path(self._tmp.name) / "zero-denominators"
        write_supply(
            root,
            "BAT0",
            type="Battery",
            present=1,
            charge_now=1000000,
            charge_full=0,
            energy_now=67020000,
            energy_full=0,
            voltage_now=13067000,
        )
        report = cider_battery.read_report(root)
        self.assertEqual(report.percent, 0)
        self.assertEqual(report.charge, 1000)

    def test_missing_optional_attributes_and_cycle_zero(self):
        write_supply(self.root, "BAT0", type="Battery")
        report = self.report()
        fields = self.assertValidRecord(report.pack())
        self.assertEqual(fields["percent"], 0)
        self.assertEqual(fields["status"], 1)
        self.assertEqual(fields["plugged"], 0)
        self.assertEqual(fields["present"], 1)  # missing present means present
        self.assertEqual(fields["temperature"], 0)
        self.assertEqual(fields["voltage"], 0)
        self.assertEqual(fields["current"], 0)
        self.assertEqual(fields["charge"], -1)
        self.assertEqual(fields["cycles"], -1)

        zero_root = Path(self._tmp.name) / "cycle-zero"
        write_supply(zero_root, "BAT0", type="Battery", present=1, cycle_count=0)
        self.assertEqual(cider_battery.read_report(zero_root).cycles, -1)
        (zero_root / "BAT0" / "cycle_count").write_text("7\n", encoding="utf-8")
        self.assertEqual(cider_battery.read_report(zero_root).cycles, 7)

    def test_absent_battery_and_missing_sysfs(self):
        write_supply(self.root, "AC", type="Mains", online=1)
        write_supply(self.root, "USB0", type="USB", online=1)
        report = self.report()
        fields = self.assertValidRecord(report.pack())
        self.assertEqual(fields["present"], 0)
        self.assertEqual(fields["percent"], 0)
        self.assertEqual(fields["status"], 1)
        self.assertEqual(fields["plugged"], 1 | 2)
        self.assertEqual(fields["charge"], -1)
        self.assertEqual(fields["cycles"], -1)

        # An empty battery slot is absent even if stale attributes remain.
        write_supply(
            self.root,
            "BAT0",
            type="Battery",
            present=0,
            capacity=77,
            status="Charging",
            voltage_now=12000000,
            current_now=1000000,
            cycle_count=9,
        )
        report = self.report()
        self.assertEqual(report.present, 0)
        self.assertEqual(report.percent, 0)
        self.assertEqual(report.status, 1)
        self.assertEqual(report.charge, -1)
        self.assertEqual(report.cycles, -1)
        self.assertValidRecord(report.pack())

        missing = Path(self._tmp.name) / "does-not-exist"
        report = cider_battery.read_report(missing)
        self.assertEqual(report.present, 0)
        self.assertEqual(report.plugged, 0)
        self.assertValidRecord(report.pack())

    def test_plugged_mapping_and_online_rules(self):
        write_supply(self.root, "AC", type="Mains", online=1)
        write_supply(self.root, "USB", type="USB", online=0)
        write_supply(self.root, "USB_PD", type="USB_PD", online=1)
        write_supply(self.root, "WIRELESS", type="Wireless", online=1)
        write_supply(self.root, "UPS", type="UPS", online=1)
        write_supply(self.root, "NO_ONLINE", type="Mains")
        write_supply(self.root, "NO_TYPE", online=1)
        self.assertEqual(self.report().plugged, 1 | 2 | 4)

    def test_malformed_and_out_of_range_values_stay_valid(self):
        write_supply(
            self.root,
            "BAT0",
            type="Battery",
            present="weird",
            status="bogus",
            capacity="not-a-number",
            voltage_now="",
            current_now="nan",
            power_now="-",
            charge_now="-1",
            cycle_count="-7",
            temp="9999",
        )
        report = self.report()
        fields = self.assertValidRecord(report.pack())
        self.assertEqual(fields["percent"], 0)
        self.assertEqual(fields["status"], 1)
        self.assertEqual(fields["present"], 1)
        self.assertEqual(fields["temperature"], 2000)
        self.assertEqual(fields["charge"], -1)
        self.assertEqual(fields["cycles"], -1)

        root = Path(self._tmp.name) / "clamped"
        write_supply(
            root,
            "BAT0",
            type="Battery",
            present=1,
            status="Charging",
            capacity=150,
            voltage_now=999999999,
            current_now=999999999999,
            charge_now=999999999999,
            cycle_count=3000000000,
            temp=-9999,
        )
        report = cider_battery.read_report(root)
        fields = self.assertValidRecord(report.pack())
        self.assertEqual(fields["percent"], 100)
        self.assertEqual(fields["voltage"], 100000)
        self.assertEqual(fields["current"], 100000)
        self.assertEqual(fields["charge"], 999999999)
        self.assertEqual(fields["cycles"], 0x7FFFFFFF)
        self.assertEqual(fields["temperature"], -2731)

    def test_does_not_open_identifier_attributes_or_write(self):
        write_supply(
            self.root,
            "BAT0",
            type="Battery",
            present=1,
            capacity=55,
            status="Discharging",
            voltage_now=12000000,
            current_now=-1000000,
            # These must never be needed or opened.
            manufacturer="Private Vendor",
            model_name="Private Model",
            serial_number="SECRET-123",
            technology="Li-poly",
            uevent="POWER_SUPPLY_SERIAL_NUMBER=SECRET-123\n",
        )
        write_supply(self.root, "AC", type="Mains", online=1)

        def snapshot():
            return {
                str(path.relative_to(self.root)): (path.read_bytes(), path.stat().st_mtime_ns)
                for path in sorted(self.root.rglob("*"))
                if path.is_file()
            }

        before = snapshot()
        opened: list[tuple[str, str]] = []
        original_open = Path.open

        def spy_open(path, mode="r", *args, **kwargs):
            opened.append((str(path), mode))
            return original_open(path, mode, *args, **kwargs)

        with mock.patch.object(Path, "open", spy_open):
            report = cider_battery.read_report(self.root)
        self.assertEqual(report.percent, 55)
        self.assertTrue(opened)
        forbidden = {
            "manufacturer",
            "model_name",
            "serial_number",
            "technology",
            "uevent",
        }
        for path_text, mode in opened:
            path = Path(path_text)
            self.assertTrue(path.is_relative_to(self.root), path_text)
            self.assertNotIn(path.name, forbidden, path_text)
            for write_flag in "wax+":
                self.assertNotIn(write_flag, mode, f"{path_text} opened with {mode}")
        self.assertEqual(snapshot(), before)


class BridgeTest(RecordAssertions, unittest.TestCase):
    def test_bridge_sends_initial_change_and_reconnect(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "power_supply"
            socket_path = base / "battery.sock"
            write_supply(
                root,
                "BAT0",
                type="Battery",
                present=1,
                status="Discharging",
                capacity=80,
                voltage_now=12000000,
                power_now=-6000000,
                cycle_count=10,
            )
            write_supply(root, "AC", type="Mains", online=0)

            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(str(socket_path))
            server.listen(1)
            server.settimeout(5.0)
            stop = threading.Event()
            bridge = cider_battery.BatteryBridge(
                socket_path,
                sysfs_root=root,
                poll_interval=0.05,
                retry_interval=0.02,
                send_timeout=1.0,
            )
            errors = []
            thread = threading.Thread(
                target=lambda: _run_bridge(bridge, stop, errors), daemon=True
            )
            conn1 = conn2 = None
            try:
                thread.start()
                conn1, _ = server.accept()
                first = self.assertValidRecord(read_record(conn1))
                self.assertEqual(first["percent"], 80)
                self.assertEqual(first["status"], 3)
                self.assertEqual(first["plugged"], 0)
                self.assertEqual(first["present"], 1)
                self.assertEqual(first["voltage"], 12000)
                self.assertEqual(first["current"], -500)
                self.assertEqual(first["charge"], -1)
                self.assertEqual(first["cycles"], 10)

                # No traffic while nothing changes.
                conn1.settimeout(0.2)
                with self.assertRaises(socket.timeout):
                    conn1.recv(1)

                (root / "BAT0" / "capacity").write_text("81\n", encoding="utf-8")
                second = self.assertValidRecord(read_record(conn1, 2.0))
                self.assertEqual(second["percent"], 81)

                # Change while disconnected: the next connection gets fresh data.
                (root / "BAT0" / "capacity").write_text("82\n", encoding="utf-8")
                conn1.close()
                conn1 = None
                conn2, _ = server.accept()
                third = self.assertValidRecord(read_record(conn2, 2.0))
                self.assertEqual(third["percent"], 82)

                stop.set()
                conn2.close()
                conn2 = None
                thread.join(2.0)
                self.assertFalse(thread.is_alive())
                self.assertEqual(errors, [])
            finally:
                stop.set()
                for conn in (conn1, conn2):
                    if conn is not None:
                        try:
                            conn.close()
                        except OSError:
                            pass
                server.close()
                thread.join(2.0)


def _run_bridge(bridge, stop, errors):
    try:
        bridge.run(stop)
    except BaseException as error:  # pytest/unittest sees the real failure
        errors.append(error)


class RealHostTest(RecordAssertions, unittest.TestCase):
    @unittest.skipUnless(REAL_SYSFS.is_dir(), "requires Linux power_supply sysfs")
    def test_real_host_report_matches_direct_sysfs(self):
        report = cider_battery.read_report(REAL_SYSFS)
        fields = self.assertValidRecord(report.pack())

        plugged = 0
        battery = None
        present = False
        fallback = None
        for entry in sorted(REAL_SYSFS.iterdir(), key=lambda path: path.name):
            if not entry.is_dir():
                continue
            kind = (direct_text(entry / "type") or "").lower()
            if kind == "battery":
                here = direct_int(entry / "present") != 0
                if here and battery is None:
                    battery = entry
                    present = True
                elif not here and fallback is None:
                    fallback = entry
            elif kind == "mains" and direct_int(entry / "online") == 1:
                plugged |= 1
            elif kind.startswith("usb") and direct_int(entry / "online") == 1:
                plugged |= 2
            elif kind == "wireless" and direct_int(entry / "online") == 1:
                plugged |= 4
        if battery is None:
            battery = fallback
            present = False

        self.assertEqual(fields["plugged"], plugged)
        if battery is None or not present:
            self.assertEqual(fields["present"], 0)
            self.assertEqual(fields["percent"], 0)
            self.assertEqual(fields["status"], 1)
            self.assertEqual(fields["charge"], -1)
            self.assertEqual(fields["cycles"], -1)
            return

        self.assertEqual(fields["present"], 1)
        status_text = (direct_text(battery / "status") or "").lower()
        status_map = {
            "unknown": 1,
            "charging": 2,
            "discharging": 3,
            "not charging": 4,
            "full": 5,
        }
        self.assertEqual(fields["status"], status_map.get(status_text, 1))

        capacity = direct_int(battery / "capacity")
        if capacity is not None:
            self.assertLessEqual(abs(fields["percent"] - max(0, min(100, capacity))), 1)

        voltage_uv = direct_int(battery / "voltage_now")
        if voltage_uv is not None:
            expected_voltage = max(0, min(100000, voltage_uv // 1000))
            self.assertLessEqual(abs(fields["voltage"] - expected_voltage), 500)

        cycles = direct_int(battery / "cycle_count")
        if cycles is None or cycles <= 0:
            self.assertEqual(fields["cycles"], -1)
        else:
            self.assertEqual(fields["cycles"], min(cycles, 0x7FFFFFFF))

        temp = direct_int(battery / "temp")
        if temp is None:
            self.assertEqual(fields["temperature"], 0)
        else:
            expected_temp = max(-2731, min(2000, temp))
            self.assertLessEqual(abs(fields["temperature"] - expected_temp), 5)

        charge_now = direct_int(battery / "charge_now")
        if charge_now is not None and charge_now >= 0:
            self.assertLessEqual(abs(fields["charge"] - charge_now // 1000), 2)
        else:
            energy_now = direct_int(battery / "energy_now")
            if (
                energy_now is not None
                and energy_now >= 0
                and voltage_uv is not None
                and voltage_uv > 0
            ):
                expected_charge = energy_now * 1000 // voltage_uv
                self.assertLessEqual(abs(fields["charge"] - expected_charge), 200)
            else:
                self.assertEqual(fields["charge"], -1)

        current_now = direct_int(battery / "current_now")
        if current_now is not None:
            expected_current = -((-abs(current_now)) // 1000) if current_now < 0 else current_now // 1000
            if fields["status"] == 2:
                expected_current = abs(expected_current)
            elif fields["status"] == 3:
                expected_current = -abs(expected_current)
            self.assertLessEqual(abs(fields["current"] - expected_current), 100)
        else:
            power_now = direct_int(battery / "power_now")
            if (
                power_now is not None
                and voltage_uv is not None
                and voltage_uv > 0
            ):
                expected_current = power_now * 1000 // voltage_uv if power_now >= 0 else -((-power_now * 1000) // voltage_uv)
                if fields["status"] == 2:
                    expected_current = abs(expected_current)
                elif fields["status"] == 3:
                    expected_current = -abs(expected_current)
                self.assertLessEqual(abs(fields["current"] - expected_current), 100)
            else:
                self.assertEqual(fields["current"], 0)

    @unittest.skipUnless(REAL_SYSFS.is_dir(), "requires Linux power_supply sysfs")
    def test_cli_real_host_isolated_socket_reconnect_and_sigterm(self):
        with tempfile.TemporaryDirectory() as directory:
            socket_path = Path(directory) / "battery.sock"
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(str(socket_path))
            server.listen(2)
            server.settimeout(5.0)
            proc = subprocess.Popen(
                [*CLI, "--socket", str(socket_path)],
                cwd=REPO_ROOT,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            conn1 = conn2 = None
            try:
                conn1, _ = server.accept()
                first = read_record(conn1, 5.0)
                self.assertRealHostSimilar(first)

                conn1.close()
                conn1 = None
                conn2, _ = server.accept()
                second = read_record(conn2, 5.0)
                self.assertRealHostSimilar(second)

                proc.send_signal(signal.SIGTERM)
                stdout, stderr = proc.communicate(timeout=5)
                self.assertEqual(proc.returncode, 0, stderr)
                self.assertEqual(stdout, "")
                self.assertEqual(stderr, "")
            finally:
                for conn in (conn1, conn2):
                    if conn is not None:
                        try:
                            conn.close()
                        except OSError:
                            pass
                server.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

    def test_cli_requires_socket_and_help_lists_it(self):
        missing = subprocess.run(
            CLI, cwd=REPO_ROOT, capture_output=True, text=True, timeout=10
        )
        self.assertEqual(missing.returncode, 2)
        self.assertIn("usage:", (missing.stderr + missing.stdout).lower())
        self.assertIn("--socket", missing.stderr + missing.stdout)
        self.assertNotIn("Traceback", missing.stderr)

        helped = subprocess.run(
            [*CLI, "--help"], cwd=REPO_ROOT, capture_output=True, text=True, timeout=10
        )
        self.assertEqual(helped.returncode, 0)
        self.assertIn("--socket", helped.stdout)
        self.assertNotIn("Traceback", helped.stderr)

    def test_cli_exits_cleanly_waiting_for_missing_socket(self):
        with tempfile.TemporaryDirectory() as directory:
            socket_path = Path(directory) / "not-created.sock"
            proc = subprocess.Popen(
                [*CLI, "--socket", str(socket_path)],
                cwd=REPO_ROOT,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                time.sleep(0.3)
                self.assertIsNone(proc.poll())
                proc.send_signal(signal.SIGINT)
                stdout, stderr = proc.communicate(timeout=5)
                self.assertEqual(proc.returncode, 0, stderr)
                self.assertEqual(stdout, "")
                self.assertEqual(stderr, "")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

    def test_cli_retries_until_socket_appears(self):
        with tempfile.TemporaryDirectory() as directory:
            socket_path = Path(directory) / "later.sock"
            proc = subprocess.Popen(
                [*CLI, "--socket", str(socket_path)],
                cwd=REPO_ROOT,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            server = conn = None
            try:
                time.sleep(0.15)
                self.assertIsNone(proc.poll())
                server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                server.bind(str(socket_path))
                server.listen(1)
                server.settimeout(5.0)
                conn, _ = server.accept()
                raw = read_record(conn, 5.0)
                self.assertValidRecord(raw)
                proc.send_signal(signal.SIGTERM)
                stdout, stderr = proc.communicate(timeout=5)
                self.assertEqual(proc.returncode, 0, stderr)
                self.assertEqual(stdout, "")
                self.assertEqual(stderr, "")
            finally:
                if conn is not None:
                    conn.close()
                if server is not None:
                    server.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
